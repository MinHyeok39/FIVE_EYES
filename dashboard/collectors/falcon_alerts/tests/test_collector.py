import json
import os
import stat
from pathlib import Path

import pytest

from collectors.falcon_alerts import checkpoint as cp_mod
from collectors.falcon_alerts.collector import Collector, JsonLineWriter
from collectors.falcon_alerts.config import Config
from collectors.falcon_alerts.transform import FORBIDDEN_SOURCE_FIELDS
from collectors.falcon_alerts.transport import FixtureTransport, RateLimited, TransientError

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "basic"


def _cfg(tmp_path, **kw):
    return Config(
        client_id=None, client_secret=None,
        output_path=str(tmp_path / "out.json"),
        checkpoint_path=str(tmp_path / "cp.json"),
        **kw,
    )


def _collector(cfg, transport):
    writer = JsonLineWriter(cfg.output_path, fsync=False)
    return Collector(cfg, transport, writer, sleep=lambda s: None)


def _lines(path):
    text = Path(path).read_text(encoding="utf-8").strip()
    return [json.loads(line) for line in text.splitlines()] if text else []


def test_run_once_writes_all(tmp_path):
    cfg = _cfg(tmp_path)
    c = _collector(cfg, FixtureTransport(str(FIX)))
    written = c.run_once(cp_mod.Checkpoint())
    assert written == 5
    assert len(_lines(cfg.output_path)) == 5


def test_pagination_collects_all(tmp_path):
    cfg = _cfg(tmp_path, page_limit=2)  # 5건을 2,2,1로 나눠 조회
    c = _collector(cfg, FixtureTransport(str(FIX)))
    assert c.run_once(cp_mod.Checkpoint()) == 5


def test_no_duplicates_on_rerun(tmp_path):
    cfg = _cfg(tmp_path)
    t = FixtureTransport(str(FIX))
    c = _collector(cfg, t)
    cp = cp_mod.Checkpoint()
    assert c.run_once(cp) == 5
    # 같은 체크포인트로 다시 → 신규 0, 파일 줄 수 그대로
    assert c.run_once(cp) == 0
    assert len(_lines(cfg.output_path)) == 5


def test_checkpoint_resume_after_restart(tmp_path):
    cfg = _cfg(tmp_path)
    c = _collector(cfg, FixtureTransport(str(FIX)))
    c.run_once(cp_mod.Checkpoint())
    reloaded = cp_mod.load(cfg.checkpoint_path)
    assert reloaded.since == "2026-11-13T09:05:45Z"  # 가장 최근 updated_timestamp
    # 재시작(새 collector, 디스크 체크포인트) → 중복 적재 없음
    c2 = _collector(cfg, FixtureTransport(str(FIX)))
    assert c2.run_once(reloaded) == 0


def test_output_has_no_forbidden_values(tmp_path):
    cfg = _cfg(tmp_path)
    _collector(cfg, FixtureTransport(str(FIX))).run_once(cp_mod.Checkpoint())
    blob = Path(cfg.output_path).read_text(encoding="utf-8")
    alerts = json.loads((FIX / "alerts.json").read_text(encoding="utf-8"))
    for alert in alerts:
        for field in FORBIDDEN_SOURCE_FIELDS:
            value = alert.get(field)
            if value:
                assert str(value) not in blob, f"{field} 값이 출력 파일에 유출됨"
    # composite_id 원문 접두사도 없어야 한다
    assert "ldt:" not in blob
    # 사용자명도 없어야 한다
    assert "labuser" not in blob and "admin" not in blob


def test_output_file_mode_640(tmp_path):
    cfg = _cfg(tmp_path)
    _collector(cfg, FixtureTransport(str(FIX))).run_once(cp_mod.Checkpoint())
    mode = stat.S_IMODE(os.stat(cfg.output_path).st_mode)
    assert mode == 0o640, oct(mode)


# ---- 재시도 ----
class FlakyTransport(FixtureTransport):
    def __init__(self, directory, fails):
        super().__init__(directory)
        self.fails = list(fails)
        self.query_calls = 0

    def query_ids(self, *a, **k):
        self.query_calls += 1
        if self.fails:
            raise self.fails.pop(0)
        return super().query_ids(*a, **k)


def test_retry_recovers_from_rate_limit_and_transient(tmp_path):
    cfg = _cfg(tmp_path, max_retries=5)
    slept = []
    t = FlakyTransport(str(FIX), fails=[RateLimited(0.01), TransientError("boom")])
    writer = JsonLineWriter(cfg.output_path, fsync=False)
    c = Collector(cfg, t, writer, sleep=slept.append)
    assert c.run_once(cp_mod.Checkpoint()) == 5
    assert t.query_calls == 3  # 2번 실패 + 1번 성공
    assert len(slept) == 2     # 실패마다 한 번씩 대기


def test_retry_gives_up_after_max(tmp_path):
    cfg = _cfg(tmp_path, max_retries=2)
    t = FlakyTransport(str(FIX), fails=[TransientError("a"), TransientError("b"), TransientError("c")])
    writer = JsonLineWriter(cfg.output_path, fsync=False)
    c = Collector(cfg, t, writer, sleep=lambda s: None)
    with pytest.raises(TransientError):
        c.run_once(cp_mod.Checkpoint())


def test_run_loop_survives_cycle_error(tmp_path):
    cfg = _cfg(tmp_path, max_retries=0, poll_interval=10)
    # 첫 주기는 던지고(소진), 두 번째 주기는 성공. 루프는 죽지 않아야 한다.
    t = FlakyTransport(str(FIX), fails=[TransientError("x")])
    writer = JsonLineWriter(cfg.output_path, fsync=False)
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        # stop()은 주기마다 2번 호출된다(while 조건 + if stop). 4번째(2주기 끝)에 멈춘다.
        return calls["n"] >= 4

    c = Collector(cfg, t, writer, sleep=lambda s: None)
    c.run_loop(stop=stop)
    # 두 번째 주기에서 5건 적재
    assert len(_lines(cfg.output_path)) == 5
