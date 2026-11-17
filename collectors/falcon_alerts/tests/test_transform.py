import json
from pathlib import Path

from collectors.falcon_alerts.config import Config
from collectors.falcon_alerts.transform import (FORBIDDEN_SOURCE_FIELDS, _normalize_ts, detection_key,
                                                field_paths, record_leaks, to_record)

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
    for key in ("detection_key", "created_timestamp", "updated_timestamp", "timestamp",
                "severity", "severity_name", "confidence", "priority_value",
                "tactic", "tactic_id", "technique", "technique_id", "detection_name",
                "objective", "scenario", "product", "platform", "pattern_id", "status",
                "hostname", "device_platform_name", "os_version", "filename", "filepath",
                "file_sha256", "cmdline", "prevention_policy_name",
                "seconds_to_triaged", "seconds_to_resolved", "pattern_disposition", "blocked"):
        assert key in rec, key
    assert rec["severity"] == 70
    assert rec["detection_name"] == "SyntheticSuspiciousPowerShell"
    assert rec["hostname"] == "SSLC2"
    assert rec["device_platform_name"] == "Windows"
    assert rec["os_version"] == "Windows 10"
    assert rec["pattern_disposition"] == 2048
    assert rec["blocked"] is True


def test_dropped_fields_never_appear_in_any_record():
    cfg = _cfg()
    for alert in _alerts():
        rec = to_record(alert, cfg)
        leaks = record_leaks(rec, alert)
        assert leaks == [], f"유출된 금지 필드: {leaks}"


def test_forbidden_toplevel_values_not_in_serialized_output():
    cfg = _cfg()
    for alert in _alerts():
        blob = json.dumps(to_record(alert, cfg), ensure_ascii=False)
        for field in FORBIDDEN_SOURCE_FIELDS:
            value = alert.get(field)
            if value:
                assert str(value) not in blob, f"{field} 값이 출력에 들어감"


def test_nested_device_values_dropped():
    # device.hostname·platform_name·os_version만 남고 나머지 중첩 값은 전부 사라진다.
    rec = to_record(_alerts()[0], _cfg())
    blob = json.dumps(rec, ensure_ascii=False)
    dev = _alerts()[0]["device"]
    for key in ("device_id", "cid", "external_ip", "local_ip", "mac_address",
                "agent_version", "config_id_base", "bios_manufacturer"):
        assert str(dev[key]) not in blob, f"device.{key} 유출"
    assert str(dev["groups"][0]) not in blob
    assert str(dev["hostinfo"]["domain"]) not in blob


def test_parent_grandparent_only_filename_and_cmdline():
    rec = to_record(_alerts()[0], _cfg())
    assert set(rec["parent"].keys()) <= {"filename", "cmdline"}
    assert set(rec["grandparent"].keys()) <= {"filename", "cmdline"}
    assert rec["parent"]["filename"] == "explorer.exe"
    blob = json.dumps(rec, ensure_ascii=False)
    parent = _alerts()[0]["parent_details"]
    for key in ("md5", "sha256", "process_id", "local_process_id",
                "process_graph_id", "user_graph_id", "user_id", "user_name"):
        assert str(parent[key]) not in blob, f"parent_details.{key} 유출"


def test_cmdline_user_folder_masked():
    rec = to_record(_alerts()[0], _cfg())
    assert "labuser" not in rec["cmdline"]
    assert r"C:\Users\***" in rec["cmdline"]


def test_filepath_masked():
    rec = to_record(_alerts()[0], _cfg())
    assert "labuser" not in rec["filepath"]
    assert r"\Users\***" in rec["filepath"]


def test_device_harddisk_path_masked_in_parent_cmdline():
    # \Device\HarddiskVolume<n>\Users\<이름>\ 형식도 마스킹된다(부모 cmdline).
    rec = to_record(_alerts()[0], _cfg())
    assert "labuser" not in rec["parent"]["cmdline"]
    assert r"\Device\HarddiskVolume1\Users\***" in rec["parent"]["cmdline"]


def test_device_harddisk_path_masked_in_grandparent_cmdline():
    # \Device\HarddiskVolume<n>\Users\<이름>\ 형식은 조부모 cmdline에서도 마스킹된다.
    rec = to_record(_alerts()[0], _cfg())
    assert "labuser" not in rec["grandparent"]["cmdline"]
    assert r"\Device\HarddiskVolume2\Users\***" in rec["grandparent"]["cmdline"]


def test_unix_home_masked_in_cmdline():
    # 세 번째 알림: /home/admin/tools/mimi.exe
    rec = to_record(_alerts()[2], _cfg())
    assert "admin" not in rec["cmdline"]
    assert "/home/***/" in rec["cmdline"]


def test_blocked_from_disposition_details():
    # 차단 계열 플래그가 하나라도 true면 blocked.
    assert to_record(_alerts()[0], _cfg())["blocked"] is True   # process_blocked
    assert to_record(_alerts()[1], _cfg())["blocked"] is True   # kill_process + quarantine_file
    assert to_record(_alerts()[4], _cfg())["blocked"] is True   # kill_process + kill_parent


def test_detect_only_is_not_blocked():
    # 차단 계열 플래그가 전부 false면 detect_only(blocked False).
    assert to_record(_alerts()[2], _cfg())["blocked"] is False  # detect/sensor_only
    assert to_record(_alerts()[3], _cfg())["blocked"] is False  # allowed


def test_tactic_toplevel_takes_priority_over_mitre():
    # 최상위 tactic이 있으면 mitre_attack[0]보다 우선.
    rec = to_record(_alerts()[0], _cfg())
    assert rec["tactic"] == "Execution"          # 최상위
    assert rec["tactic"] != "MITRE-Execution"    # mitre_attack[0]이 아님
    assert rec["tactic_id"] == "TA0002"


def test_tactic_falls_back_to_mitre_when_toplevel_absent():
    # 네 번째 알림은 최상위 tactic이 없고 mitre_attack만 있다.
    rec = to_record(_alerts()[3], _cfg())
    assert rec["tactic"] == "Discovery"
    assert rec["tactic_id"] == "TA0007"
    assert rec["technique_id"] == "T1082"


def test_cmdline_truncated():
    cfg = Config(client_id=None, client_secret=None, cmdline_max=10)
    rec = to_record(_alerts()[0], cfg)
    assert rec["cmdline"].endswith("[truncated]")


def test_normalize_ts_trims_subseconds_to_z():
    assert _normalize_ts("2026-11-13T07:12:00.123Z") == "2026-11-13T07:12:00Z"
    assert _normalize_ts("2026-11-13T07:12:00.123456789Z") == "2026-11-13T07:12:00Z"
    assert _normalize_ts("2026-11-13T07:12:00Z") == "2026-11-13T07:12:00Z"


def test_normalize_ts_converts_offset_to_utc():
    assert _normalize_ts("2026-11-13T16:12:00+09:00") == "2026-11-13T07:12:00Z"


def test_normalize_ts_passthrough_on_unparseable():
    assert _normalize_ts("not-a-time") == "not-a-time"
    assert _normalize_ts(None) is None


def test_to_record_normalizes_timestamps():
    alert = {"composite_id": "ldt:x:1", "created_timestamp": "2026-11-13T07:12:00.987Z",
             "updated_timestamp": "2026-11-13T16:12:30+09:00", "timestamp": "2026-11-13T07:11:58.5Z"}
    rec = to_record(alert, _cfg())
    assert rec["created_timestamp"] == "2026-11-13T07:12:00Z"
    assert rec["updated_timestamp"] == "2026-11-13T07:12:30Z"
    assert rec["timestamp"] == "2026-11-13T07:11:58Z"


def test_field_paths_has_no_values():
    # 점검 모드: 중첩·목록까지 경로만, 원문 값은 전혀 없음.
    alert = _alerts()[0]
    paths = field_paths(alert)
    assert "device.hostname" in paths
    assert "mitre_attack[].technique_id" in paths
    assert "pattern_disposition_details.process_blocked" in paths
    assert "parent_details.cmdline" in paths
    # 값은 어디에도 들어가면 안 된다.
    joined = "\n".join(paths)
    for value in ("SSLC2", "labuser", "powershell.exe", alert["composite_id"],
                  alert["device"]["local_ip"]):
        assert value not in joined
