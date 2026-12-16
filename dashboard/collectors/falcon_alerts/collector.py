"""수집 오케스트레이션: 조회 → 상세 → 허용 필드 추출 → 한 줄씩 적재 → 체크포인트.

재시도·백오프는 여기서만 한다. 한 주기가 실패해도 다음 주기에 이어서 한다.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import checkpoint as checkpoint_mod
from .transform import detection_key, field_paths, to_record
from .transport import AuthError, RateLimited, TransientError, TransportError

log = logging.getLogger("fiveeyes.mdr.collector")

SORT = "updated_timestamp|asc"


def _chunks(seq, size):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _sha256_id(composite_id: str) -> str:
    import hashlib
    return hashlib.sha256(str(composite_id).encode("utf-8")).hexdigest()


class JsonLineWriter:
    """JSON 한 줄씩 append. 생성 시 소유자 쓰기 + 그룹 읽기(0640)로 Splunk가 읽게 한다."""

    def __init__(self, path: str, fsync: bool = True):
        self.path = Path(path)
        self.fsync = fsync
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            os.close(fd)
            # umask와 무관하게 소유자 rw + 그룹 r 보장(Splunk가 그룹으로 읽게).
            os.chmod(self.path, 0o640)

    def write(self, line: str) -> None:
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(line if line.endswith("\n") else line + "\n")
            handle.flush()
            if self.fsync:
                os.fsync(handle.fileno())

    def write_record(self, record: dict) -> None:
        import json
        self.write(json.dumps(record, ensure_ascii=False))


class Collector:
    def __init__(self, cfg, transport, writer, clock=time.time, sleep=time.sleep):
        self.cfg = cfg
        self.transport = transport
        self.writer = writer
        self._clock = clock
        self._sleep = sleep

    # ---- 재시도 ----
    def _with_retry(self, fn, *args):
        attempt = 0
        while True:
            try:
                return fn(*args)
            except RateLimited as exc:
                attempt += 1
                if attempt > self.cfg.max_retries:
                    raise
                wait = min(exc.retry_after, self.cfg.backoff_cap)
                log.warning("rate limited; %ss 뒤 재시도 (%d/%d)", wait, attempt, self.cfg.max_retries)
                self._sleep(wait)
            except TransientError as exc:
                attempt += 1
                if attempt > self.cfg.max_retries:
                    raise
                wait = min(self.cfg.backoff_base ** attempt, self.cfg.backoff_cap)
                log.warning("일시 오류(%s); %ss 뒤 재시도 (%d/%d)", exc, wait, attempt, self.cfg.max_retries)
                self._sleep(wait)

    def _since(self, cp, now: float | None = None) -> str:
        """조회 하한(초 단위 UTC 'Z'). 조건은 `updated_timestamp:>'하한'`(초과)이다.

        하한 = min(cp.since, 마지막 성공 조회 시작 − 겹침 여유).
        - cp.since는 받은 알림의 updated_timestamp 최댓값(올림)이라, 갱신만 있는 주기에도 앞으로 간다.
        - 겹침 여유 안에서는 하한을 시계 기준으로 낮춰, since보다 이른 시각인데 늦게 보인 알림도 받는다
          (중복은 detection_key로 거른다). 여유가 지나면 하한 = since라 같은 알림을 다시 조회하지 않는다.
        - 기준을 '지난 성공 조회 시작'으로 잡아, 주기를 여러 번 건너뛴 뒤에도 그 앞부터 다시 본다.
        - 이 서버 시계가 앞으로 튀어도 하한은 since를 넘지 않는다(min).
        """
        now = self._clock() if now is None else now
        if not cp.since:
            start = datetime.fromtimestamp(now, tz=timezone.utc) - timedelta(days=self.cfg.initial_lookback_days)
            return start.strftime("%Y-%m-%dT%H:%M:%SZ")
        anchor = checkpoint_mod.ts_to_epoch(cp.queried_at)
        if anchor is None:
            anchor = now
        window = checkpoint_mod.ts_floor_epoch(anchor - self.cfg.since_overlap)
        return min(cp.since, window)

    # ---- 한 주기 ----
    def run_once(self, cp) -> int:
        started = self._clock()
        fql = self.cfg.fql_template.format(since=self._since(cp, started))
        offset, total, collected = 0, None, []
        while True:
            res = self._with_retry(self.transport.query_ids, fql, SORT, self.cfg.page_limit, offset)
            ids = res.get("ids") or []
            total = res.get("total") if total is None else total
            if not ids:
                break
            collected.extend(ids)
            offset += len(ids)
            if total is not None and offset >= total:
                break

        # 이미 기록한 탐지(같은 composite_id)는 상세 조회 전에 거른다.
        fresh = [i for i in collected if not cp.seen(_sha256_id(i))]
        written = 0
        for batch in _chunks(fresh, self.cfg.entities_batch):
            alerts = self._with_retry(self.transport.get_entities, batch)
            for alert in alerts:
                # since는 원본 updated_timestamp(소수부 포함)로 옮긴다. 기록의 값은 초 단위로 잘려 있어
                # 그대로 쓰면 그 알림이 매 주기 다시 조회된다.
                cp.advance(alert.get("updated_timestamp"))
                key = detection_key(alert)
                if not key or cp.seen(key):
                    continue
                record = to_record(alert, self.cfg)
                self.writer.write_record(record)
                cp.mark(key, alert.get("updated_timestamp") or record.get("updated_timestamp"))
                written += 1
        # 이미 기록한 알림만 갱신된 경우에도 since를 옮긴다. 결과는 updated_timestamp 오름차순이라
        # 마지막 하나가 가장 늦다. 그것이 이미 기록한 것이면 상세를 1건만 조회해 시각을 얻는다
        # (기록은 하지 않는다 — 알림당 한 줄 유지).
        if collected and collected[-1] not in fresh:
            for alert in self._with_retry(self.transport.get_entities, [collected[-1]]):
                cp.advance(alert.get("updated_timestamp"))
        cp.queried_at = checkpoint_mod.ts_floor_epoch(started)
        checkpoint_mod.save(self.cfg.checkpoint_path, cp)
        log.info("주기 완료: 조회 %d건, 신규 적재 %d건", len(collected), written)
        return written

    # ---- 점검: 값 없이 필드 '경로'만 ----
    def sample_field_paths(self, max_alerts: int = 50) -> list[str]:
        """한 페이지만 조회·상세해 응답의 필드 '경로'만 모아 돌려준다(값은 버린다).

        N5 첫 실행에서 실제 응답 구조를 값 없이 점검하는 용도. 출력 파일·체크포인트를
        만들지 않고, 원문 값은 어디에도 남기지 않는다.
        """
        cp = checkpoint_mod.Checkpoint()
        fql = self.cfg.fql_template.format(since=self._since(cp))
        limit = min(self.cfg.page_limit, max_alerts)
        res = self._with_retry(self.transport.query_ids, fql, SORT, limit, 0)
        ids = (res.get("ids") or [])[:max_alerts]
        paths: set[str] = set()
        for batch in _chunks(ids, self.cfg.entities_batch):
            for alert in self._with_retry(self.transport.get_entities, batch):
                paths |= field_paths(alert)
        return sorted(paths)

    # ---- 상주 루프 ----
    def run_loop(self, stop=lambda: False) -> None:
        cp = checkpoint_mod.load(self.cfg.checkpoint_path)
        while not stop():
            try:
                self.run_once(cp)
            except AuthError as exc:
                log.error("인증 오류 — 이번 주기 건너뜀: %s", exc)
            except TransportError as exc:
                log.error("전송 오류 — 이번 주기 건너뜀: %s", exc)
            except Exception:  # noqa: BLE001 - 루프는 어떤 오류로도 죽지 않는다
                log.exception("예상치 못한 오류 — 이번 주기 건너뜀")
            if stop():
                break
            self._sleep(self.cfg.poll_interval)
