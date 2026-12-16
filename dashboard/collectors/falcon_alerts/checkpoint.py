"""체크포인트: 조회 기준 시각(since), 마지막 성공 조회 시각(queried_at), 최근 detection_key들.

재시작해도 이어서 수집하고, updated_timestamp가 같은 경계의 중복을 거른다.
파일은 원자적으로 쓰고 소유자만 읽도록 0600으로 만든다.

- since: 조회 결과로 받은 알림(새로 적재한 것 + 이미 기록한 것)의 updated_timestamp 최댓값을
  초 단위로 올림한 UTC 'Z' 문자열. 같은 형식이라 문자열 비교로 순서를 정할 수 있다.
- queried_at: 마지막으로 성공한 주기의 조회 시작 시각(이 서버 시계, UTC 'Z', 초 단위 내림).
  겹침 여유의 기준으로만 쓴다(collector._since 참고).
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 경계 타임스탬프에서 중복을 거르기 위해 유지하는 최근 키의 최대 개수.
MAX_SEEN_KEYS = 2000

TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# 2026-11-18T04:38:01Z / 2026-11-18T04:38:01.580497838Z / 2026-11-18T13:38:01+09:00
_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)


def _parse(value) -> tuple[datetime, bool] | None:
    """(초 단위로 자른 UTC 시각, 0이 아닌 소수부가 있었는지). 못 읽으면 None."""
    if not isinstance(value, str):
        return None
    m = _TS_RE.match(value.strip())
    if not m:
        return None
    date, clock, frac, zone = m.groups()
    if zone is None or zone == "Z":
        zone = "+00:00"
    elif ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    try:
        dt = datetime.fromisoformat(f"{date}T{clock}{zone}")
    except ValueError:
        return None
    return dt.astimezone(timezone.utc), bool(frac and frac.strip("0"))


def ts_ceil_second(value) -> str | None:
    """시각을 초 단위로 올림한 UTC 'Z' 문자열. 소수부가 0이면 그대로(초 단위 값은 바뀌지 않는다).

    조회 조건은 `updated_timestamp:>'since'`(초과)라서, 소수부가 있는 시각을 내림하면
    그 알림이 매 주기 다시 조회된다. 그래서 올림한다.
    """
    parsed = _parse(value)
    if parsed is None:
        return None
    dt, has_fraction = parsed
    if has_fraction:
        dt += timedelta(seconds=1)
    return dt.strftime(TS_FORMAT)


def ts_floor_epoch(epoch: float) -> str:
    """이 서버 시계(epoch 초)를 초 단위로 내림한 UTC 'Z' 문자열."""
    return datetime.fromtimestamp(int(epoch // 1), tz=timezone.utc).strftime(TS_FORMAT)


def ts_to_epoch(value) -> float | None:
    parsed = _parse(value)
    return None if parsed is None else parsed[0].timestamp()


class Checkpoint:
    def __init__(self, since: str | None = None, seen_keys: list[str] | None = None,
                 queried_at: str | None = None):
        # 예전 파일의 since도 같은 형식으로 맞춘다(못 읽으면 원문 유지 — 조회 조건에 그대로 쓰인다).
        self.since = ts_ceil_second(since) or since
        self.queried_at = queried_at if ts_to_epoch(queried_at) is not None else None
        # 순서 유지 + 빠른 조회를 위해 dict를 집합처럼 쓴다.
        self._seen: dict[str, None] = dict.fromkeys(seen_keys or [])

    def seen(self, key: str) -> bool:
        return key in self._seen

    def advance(self, updated_timestamp: str | None) -> None:
        """since를 앞으로만 옮긴다(올림한 값이 지금보다 클 때만)."""
        candidate = ts_ceil_second(updated_timestamp)
        if candidate and (self.since is None or candidate > self.since):
            self.since = candidate

    def mark(self, key: str, updated_timestamp: str | None) -> None:
        self._seen[key] = None
        self.advance(updated_timestamp)
        while len(self._seen) > MAX_SEEN_KEYS:
            # 가장 오래 전에 넣은 키부터 버린다(경계 밖이라 다시 올 일이 적다).
            self._seen.pop(next(iter(self._seen)))

    def to_dict(self) -> dict:
        return {"since": self.since, "queried_at": self.queried_at,
                "seen_keys": list(self._seen.keys())}


def load(path: str) -> Checkpoint:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Checkpoint()
    if not isinstance(data, dict):
        return Checkpoint()
    return Checkpoint(since=data.get("since"), seen_keys=data.get("seen_keys") or [],
                      queried_at=data.get("queried_at"))


def save(path: str, checkpoint: Checkpoint) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    payload = json.dumps(checkpoint.to_dict(), ensure_ascii=False)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        pass
    os.replace(tmp, target)
