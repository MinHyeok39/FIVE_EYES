import json
from pathlib import Path

from collectors.falcon_alerts.config import Config
from collectors.falcon_alerts.transform import (FORBIDDEN_SOURCE_FIELDS, detection_key, record_leaks, to_record)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "basic"


def _alerts():
    return json.loads((FIX / "alerts.json").read_text(encoding="utf-8"))


def _cfg():
    return Config(client_id=None, client_secret=None)


def test_detection_key_is_sha256_of_composite_id():
    import hashlib
    alert = _alerts()[0]
    expected = hashlib.sha256(alert["composite_id"].encode()).hexdigest()
    assert detection_key(alert) == expected
    assert len(detection_key(alert)) == 64


def test_keep_fields_present():
    rec = to_record(_alerts()[0], _cfg())
    for key in ("detection_key", "created_timestamp", "updated_timestamp", "severity", "severity_name",
                "tactic", "technique", "technique_id", "detection_name", "hostname", "file_sha256", "status"):
        assert key in rec, key
    assert rec["severity"] == 70
    assert rec["detection_name"] == "SyntheticSuspiciousPowerShell"
    assert rec["blocked"] is True


def test_dropped_fields_never_appear_in_any_record():
    cfg = _cfg()
    for alert in _alerts():
        rec = to_record(alert, cfg)
        leaks = record_leaks(rec, alert)
        assert leaks == [], f"유출된 금지 필드: {leaks}"


def test_forbidden_values_not_in_serialized_output():
    cfg = _cfg()
    for alert in _alerts():
        blob = json.dumps(to_record(alert, cfg), ensure_ascii=False)
        for field in FORBIDDEN_SOURCE_FIELDS:
            value = alert.get(field)
            if value:
                assert str(value) not in blob, f"{field} 값이 출력에 들어감"


def test_cmdline_user_folder_masked():
    rec = to_record(_alerts()[0], _cfg())
    assert "labuser" not in rec["cmdline"]
    assert r"C:\Users\***" in rec["cmdline"]


def test_unix_home_masked_in_cmdline():
    # 세 번째 알림: /home/admin/tools/mimi.exe
    rec = to_record(_alerts()[2], _cfg())
    assert "admin" not in rec["cmdline"]
    assert "/home/***/" in rec["cmdline"]


def test_blocked_flag_negative_phrasing():
    # "Detection only, not blocked" → blocked False (버그 회귀 방지)
    rec = to_record(_alerts()[2], _cfg())
    assert rec["blocked"] is False
    # "Allowed" → False
    rec4 = to_record(_alerts()[3], _cfg())
    assert rec4["blocked"] is False


def test_cmdline_truncated():
    cfg = Config(client_id=None, client_secret=None, cmdline_max=10)
    rec = to_record(_alerts()[0], cfg)
    assert rec["cmdline"].endswith("[truncated]")
