"""조회 기준 시각(since) 전진·겹침 여유 시험 (백로그 22.7-1).

FixtureTransport는 FQL을 무시하므로, 여기서는 `updated_timestamp:>'X'` 조건을 실제로 적용하고
알림을 갱신·지연 노출할 수 있는 가짜 API(TimelineTransport)를 쓴다. 시계도 가짜다.
"""
import json
import re
from pathlib import Path

from collectors.falcon_alerts import checkpoint as cp_mod
from collectors.falcon_alerts.collector import Collector, JsonLineWriter
from collectors.falcon_alerts.config import Config

T0 = 1795046400.0  # 가짜 시계 시작(epoch 초). 아래 알림 시각은 모두 이것을 기준으로 만든다.
FQL_RE = re.compile(r"updated_timestamp:>'([^']+)'")


def iso(epoch, frac=""):
    return cp_mod.ts_floor_epoch(epoch)[:-1] + frac + "Z"


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now


class TimelineTransport:
    """조회 조건을 적용하는 가짜 API. visible=False인 알림은 아직 API에 안 보이는 것."""

    def __init__(self):
        self.alerts = {}      # composite_id -> alert
        self.visible = {}     # composite_id -> bool
        self.queries = []     # (하한 문자열, 돌려준 id 목록)
        self.entity_calls = []

    def put(self, cid, updated, visible=True, created=None):
        self.alerts[cid] = {
            "composite_id": cid,
            "created_timestamp": created or updated,
            "updated_timestamp": updated,
            "display_name": "TestDetection",
            "severity": 50,
            "product": "epp",
            "device": {"hostname": "HOST-A"},
        }
        self.visible[cid] = visible

    def update(self, cid, updated):
        self.alerts[cid]["updated_timestamp"] = updated

    def ensure_token(self):
        pass

    def query_ids(self, fql, sort, limit, offset):
        bound = FQL_RE.search(fql).group(1)
        lo = cp_mod.ts_to_epoch(bound)
        hits = [a for cid, a in self.alerts.items()
                if self.visible[cid] and self._epoch(a["updated_timestamp"]) > lo]
        hits.sort(key=lambda a: self._epoch(a["updated_timestamp"]))
        ids = [a["composite_id"] for a in hits]
        if offset == 0:
            self.queries.append((bound, ids))
        return {"ids": ids[offset:offset + limit], "total": len(ids)}

    def get_entities(self, ids):
        self.entity_calls.append(list(ids))
        return [self.alerts[i] for i in ids if i in self.alerts]

    @staticmethod
    def _epoch(value):
        # 소수부까지 비교한다(실제 API처럼).
        m = re.match(r"^(.*?)(?:\.(\d+))?Z$", value)
        base = cp_mod.ts_to_epoch(m.group(1) + "Z")
        return base + (float("0." + m.group(2)) if m.group(2) else 0.0)


def make(tmp_path, overlap=180, interval=60):
    cfg = Config(client_id=None, client_secret=None,
                 output_path=str(tmp_path / "out.json"),
                 checkpoint_path=str(tmp_path / "cp.json"),
                 poll_interval=interval, since_overlap=overlap)
    clock = Clock()
    api = TimelineTransport()
    writer = JsonLineWriter(cfg.output_path, fsync=False)
    col = Collector(cfg, api, writer, clock=clock, sleep=lambda s: None)
    return cfg, clock, api, col


def lines(cfg):
    p = Path(cfg.output_path)
    text = p.read_text(encoding="utf-8").strip() if p.exists() else ""
    return [json.loads(x) for x in text.splitlines()] if text else []


def cycle(col, clock, cp, step=60):
    clock.now += step
    return col.run_once(cp)


# ---- 1. 갱신만 있는 주기를 반복해도 같은 알림을 매번 다시 조회하지 않는다 ----
def test_update_only_cycles_stop_requerying(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    for i in range(3):
        api.put(f"ldt:a:{i}", iso(T0 - 600 + i))
    assert cycle(col, clock, cp) == 3
    # 세 알림이 모두 나중에 갱신된다(운영 11/18 오후와 같은 모양: 조회 3건, 신규 0건이 반복되던 원인)
    for i in range(3):
        api.update(f"ldt:a:{i}", iso(clock.now + 5 + i, ".580497838"))
    returned = []
    for _ in range(10):
        assert cycle(col, clock, cp) == 0
        returned.append(len(api.queries[-1][1]))
    assert returned[0] == 3
    # 겹침 여유(180초)+주기(60초) 안에서만 다시 보이고, 그 뒤로는 0건이 이어진다.
    assert sum(1 for n in returned if n) <= (180 + 60) // 60 + 1
    assert returned[-5:] == [0] * 5
    assert len(lines(cfg)) == 3  # 중복 적재 없음
    # since는 갱신 시각(소수부 올림)까지 왔다.
    assert cp.since == cp_mod.ts_ceil_second(api.alerts["ldt:a:2"]["updated_timestamp"])


def test_seen_only_cycle_fetches_single_entity(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    for i in range(3):
        api.put(f"ldt:a:{i}", iso(T0 - 600 + i))
    cycle(col, clock, cp)
    api.entity_calls.clear()
    for i in range(3):
        api.update(f"ldt:a:{i}", iso(clock.now + 1 + i))
    cycle(col, clock, cp)
    # 이미 기록한 알림만 조회됐을 때 상세는 가장 늦은 1건만 본다.
    assert api.entity_calls == [["ldt:a:2"]]


def test_since_advances_before_window_passes_then_bound_is_since(tmp_path):
    cfg, clock, api, col = make(tmp_path, overlap=120)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(T0 - 3600))
    cycle(col, clock, cp)
    api.update("ldt:a:0", iso(clock.now + 10))
    for _ in range(6):
        cycle(col, clock, cp)
    # 여유가 지나면 하한 = since(갱신 시각)이다.
    assert api.queries[-1][0] == cp.since == iso(T0 + 60 + 10)


# ---- 2. 새 알림은 빠짐없이 적재 ----
def test_new_alert_after_update_only_cycles_is_written_once(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(T0 - 600))
    cycle(col, clock, cp)
    api.update("ldt:a:0", iso(clock.now + 3))
    for _ in range(6):
        cycle(col, clock, cp)
    api.put("ldt:b:0", iso(clock.now + 20))
    total = sum(cycle(col, clock, cp) for _ in range(6))
    assert total == 1
    assert len(lines(cfg)) == 2


def test_many_new_alerts_over_many_cycles_none_missing(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    expected = 0
    for n in range(30):
        # 매 주기 새 알림 1건 + 앞 알림 하나 갱신
        api.put(f"ldt:n:{n}", iso(clock.now + 7, ".25"))
        expected += 1
        if n:
            api.update(f"ldt:n:{n - 1}", iso(clock.now + 9))
        cycle(col, clock, cp)
    cycle(col, clock, cp)
    assert len(lines(cfg)) == expected


# ---- 3. 경계 시각 겹침 ----
def test_late_visible_alert_older_than_since_is_caught(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    # A가 먼저 보여 since가 A 시각으로 간 뒤, A보다 30초 이른 B가 한 주기 늦게 보인다.
    api.put("ldt:a:0", iso(clock.now + 30))
    api.put("ldt:b:0", iso(clock.now + 0), visible=False)
    assert cycle(col, clock, cp) == 1
    assert cp.since == iso(T0 + 30)
    api.visible["ldt:b:0"] = True
    assert cycle(col, clock, cp) == 1  # 겹침 여유 안이라 받는다
    assert len(lines(cfg)) == 2


def test_same_second_boundary_alert_is_caught_and_not_duplicated(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    # 같은 초 안의 두 알림: .100은 바로, .900은 한 주기 늦게 보인다.
    api.put("ldt:a:0", iso(clock.now + 20, ".100"))
    api.put("ldt:b:0", iso(clock.now + 20, ".900"), visible=False)
    assert cycle(col, clock, cp) == 1
    api.visible["ldt:b:0"] = True
    assert cycle(col, clock, cp) == 1
    for _ in range(5):
        assert cycle(col, clock, cp) == 0
    assert len(lines(cfg)) == 2


def test_alert_hidden_before_outage_is_caught_after_resume(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(clock.now + 40))
    api.put("ldt:b:0", iso(clock.now + 20), visible=False)
    assert cycle(col, clock, cp) == 1
    # 17분 동안 주기 실패(오늘 아침 DNS 장애와 같은 모양) — 성공 주기가 없으면 queried_at은 그대로다.
    clock.now += 17 * 60
    api.visible["ldt:b:0"] = True
    assert cycle(col, clock, cp) == 1
    assert len(lines(cfg)) == 2


def test_clock_jump_forward_does_not_skip_past_since(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(clock.now + 10))
    cycle(col, clock, cp)
    since = cp.since
    clock.now += 3 * 86400  # 이 서버 시계가 사흘 앞으로 튐 → queried_at도 미래 시각이 된다
    assert cycle(col, clock, cp) == 0
    api.put("ldt:b:0", iso(T0 + 200))  # 실제로는 조금 뒤의 새 알림
    assert cycle(col, clock, cp) == 1
    assert api.queries[-1][0] == since  # 하한은 since를 넘지 않는다


def test_query_bound_stays_whole_seconds(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(clock.now + 1, ".580497838"))
    for _ in range(5):
        cycle(col, clock, cp)
    for bound, _ in api.queries:
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", bound), bound


# ---- 체크포인트 ----
def test_checkpoint_saves_queried_at_and_resumes(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(clock.now + 1))
    cycle(col, clock, cp)
    data = json.loads(Path(cfg.checkpoint_path).read_text(encoding="utf-8"))
    assert data["queried_at"] == iso(clock.now)
    reloaded = cp_mod.load(cfg.checkpoint_path)
    assert reloaded.since == cp.since and reloaded.queried_at == cp.queried_at
    assert reloaded.seen(next(iter(cp.to_dict()["seen_keys"])))


def test_old_checkpoint_without_queried_at_loads(tmp_path):
    path = tmp_path / "cp.json"
    path.write_text(json.dumps({"since": "2026-11-18T04:38:01Z", "seen_keys": ["k1"]}), encoding="utf-8")
    cp = cp_mod.load(str(path))
    assert cp.since == "2026-11-18T04:38:01Z" and cp.queried_at is None and cp.seen("k1")


def test_failed_cycle_does_not_move_queried_at(tmp_path):
    cfg, clock, api, col = make(tmp_path)
    cp = cp_mod.Checkpoint()
    api.put("ldt:a:0", iso(clock.now + 1))
    cycle(col, clock, cp)
    before = cp.queried_at

    def boom(*a, **k):
        from collectors.falcon_alerts.transport import TransportError
        raise TransportError("down")

    api.query_ids, saved = boom, api.query_ids
    clock.now += 60
    try:
        col.run_once(cp)
    except Exception:
        pass
    api.query_ids = saved
    assert cp.queried_at == before


def test_ts_ceil_second():
    assert cp_mod.ts_ceil_second("2026-11-18T04:38:01Z") == "2026-11-18T04:38:01Z"
    assert cp_mod.ts_ceil_second("2026-11-18T04:38:01.000Z") == "2026-11-18T04:38:01Z"
    assert cp_mod.ts_ceil_second("2026-11-18T04:38:01.580497838Z") == "2026-11-18T04:38:02Z"
    assert cp_mod.ts_ceil_second("2026-11-18T04:38:59.1Z") == "2026-11-18T04:39:00Z"
    assert cp_mod.ts_ceil_second("2026-11-18T13:38:01+09:00") == "2026-11-18T04:38:01Z"
    assert cp_mod.ts_ceil_second("2026-11-18T13:38:01+0900") == "2026-11-18T04:38:01Z"
    assert cp_mod.ts_ceil_second("not a time") is None
    assert cp_mod.ts_ceil_second(None) is None


def test_advance_compares_fraction_correctly():
    # 문자열 그대로 비교하면 '.5Z' < 'Z'라 순서가 뒤집힌다. 올림 형식으로 비교해야 한다.
    cp = cp_mod.Checkpoint(since="2026-11-18T04:38:01Z")
    cp.advance("2026-11-18T04:38:01.5Z")
    assert cp.since == "2026-11-18T04:38:02Z"
    cp.advance("2026-11-18T04:38:01Z")
    assert cp.since == "2026-11-18T04:38:02Z"
