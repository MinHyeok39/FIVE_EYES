"""알림 → 최소 수집 레코드. 허용 목록 방식: 남길 필드만 꺼내고 나머지는 전부 버린다.

실제 Alerts v2 응답은 중첩 구조다(device{}, mitre_attack[], pattern_disposition_details{},
parent_details{}, grandparent_details{}). 남길 값만 꺼내고 식별자·단말 상세·해시·부모/조부모의
ID·사용자 정보는 전부 버린다. 명령줄·경로의 사용자 폴더명은 마스킹한다.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from .masking import mask_user_paths, truncate

SCHEMA = "fiveeyes.mdr.alert.v1"

# 최상위에서 절대 저장하지 않는 원본 스칼라 필드(허용 목록이 1차 방어, 이 집합은 시험·문서용 2차 확인).
# device·parent_details·grandparent_details 등 중첩은 record_leaks가 경로별로 따로 검사한다.
FORBIDDEN_SOURCE_FIELDS = (
    "cid", "aid", "agent_id", "device_id", "sensor_id",
    "origin_cid", "aggregate_id", "control_graph_id", "event_correlation_id",
    "indicator_id", "poly_id", "prevention_policy_id",
    "local_ip", "external_ip", "falcon_host_link",
    "user_name", "username", "user_id", "logon_domain",
    "md5", "sha1", "composite_id", "id",
)

# device에서 남길 필드(나머지 중첩 값은 전부 버린다).
DEVICE_KEEP = ("hostname", "platform_name", "os_version")

# 부모·조부모에서 남길 필드(나머지는 ID·해시·사용자 정보라 전부 버린다).
LINEAGE_KEEP = ("filename", "cmdline")

# pattern_disposition_details의 '차단 계열' 플래그. 하나라도 true면 blocked.
BLOCK_FLAGS = (
    "process_blocked", "kill_process", "kill_parent", "kill_subprocess",
    "quarantine_file", "quarantine_machine", "operation_blocked",
    "registry_operation_blocked", "suspend_process", "suspend_parent",
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalize_ts(value: Any) -> Any:
    """ISO8601 시각을 초단위 UTC 'Z'로 통일한다(밀리초·나노초 소수부 제거, 오프셋→UTC).

    수집기 출력(_raw)을 결정적으로 만들어 Splunk props(_time)·N3 event_key 되읽기를 단순화한다.
    파싱 못 하는 값은 원문 그대로 둔다.
    """
    if not isinstance(value, str) or not value:
        return value
    text = re.sub(r"\.\d+", "", value.strip(), count=1)  # 소수부 제거
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _first(alert: dict, *names: str) -> Any:
    for name in names:
        value = alert.get(name)
        if value not in (None, ""):
            return value
    return None


def _as_int(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str) and value.lstrip("-").isdigit():
        return int(value)
    return value


def detection_key(alert: dict) -> str | None:
    """중복 제거·근거 키: composite_id의 sha256. composite_id·id 원문은 저장하지 않는다."""
    composite = _first(alert, "composite_id", "id")
    return _sha256(str(composite)) if composite else None


def _mitre_first(alert: dict) -> dict:
    mitre = alert.get("mitre_attack")
    if isinstance(mitre, list) and mitre and isinstance(mitre[0], dict):
        return mitre[0]
    return {}


def _lineage(node: Any, cfg) -> dict | None:
    """부모·조부모에서 filename과 마스킹한 cmdline만 꺼낸다. ID·해시·사용자 정보는 버린다."""
    if not isinstance(node, dict):
        return None
    out: dict[str, Any] = {}
    filename = node.get("filename")
    if filename:
        out["filename"] = mask_user_paths(filename)
    cmdline = node.get("cmdline")
    if cmdline:
        out["cmdline"] = truncate(mask_user_paths(cmdline), cfg.cmdline_max)
    return out or None


def to_record(alert: dict, cfg) -> dict:
    """하나의 Falcon 알림을 허용 필드만 담은 적재 레코드로 바꾼다.

    명령줄·파일 경로 안의 사용자 폴더명(`C:\\Users\\<이름>\\`, `/home/<이름>/`,
    `\\Device\\HarddiskVolume<숫자>\\Users\\<이름>\\` 포함)은 마스킹한다.
    식별자·단말 상세·해시·부모/조부모의 ID·사용자 정보는 절대 담지 않는다.
    """
    device = alert.get("device") if isinstance(alert.get("device"), dict) else {}
    mitre = _mitre_first(alert)

    # tactic·technique: 최상위 우선, 없으면 mitre_attack[0]로 폴백.
    tactic = _first(alert, "tactic") or mitre.get("tactic")
    tactic_id = _first(alert, "tactic_id") or mitre.get("tactic_id")
    technique = _first(alert, "technique") or mitre.get("technique")
    technique_id = _first(alert, "technique_id") or mitre.get("technique_id")

    # 단말 이름: device.hostname → 없으면 host_names[0].
    hostname = device.get("hostname")
    if not hostname:
        host_names = alert.get("host_names")
        if isinstance(host_names, list) and host_names:
            hostname = host_names[0]

    filename = _first(alert, "filename")
    filepath = _first(alert, "filepath")
    cmdline = _first(alert, "cmdline", "command_line")
    details = alert.get("pattern_disposition_details")

    record = {
        "schema": SCHEMA,
        "detection_key": detection_key(alert),
        "created_timestamp": _normalize_ts(_first(alert, "created_timestamp")),
        "updated_timestamp": _normalize_ts(_first(alert, "updated_timestamp")),
        "timestamp": _normalize_ts(_first(alert, "timestamp")),
        "severity": _as_int(_first(alert, "severity")),
        "severity_name": _first(alert, "severity_name"),
        "confidence": _first(alert, "confidence"),
        "priority_value": _first(alert, "priority_value"),
        "tactic": tactic,
        "tactic_id": tactic_id,
        "technique": technique,
        "technique_id": technique_id,
        "detection_name": _first(alert, "display_name", "name", "detection_name"),
        "objective": _first(alert, "objective"),
        "scenario": _first(alert, "scenario"),
        "description": truncate(_first(alert, "description"), cfg.description_max),
        "product": _first(alert, "product"),
        "platform": _first(alert, "platform"),
        "pattern_id": _first(alert, "pattern_id"),
        "status": _first(alert, "status"),
        "hostname": hostname,
        "device_platform_name": device.get("platform_name"),
        "os_version": device.get("os_version"),
        "filename": mask_user_paths(filename) if filename else None,
        # 경로·명령줄은 마스킹을 먼저 하고 자른다: 잘린 꼬리에 사용자 폴더명이 남지 않게.
        "filepath": truncate(mask_user_paths(filepath), cfg.cmdline_max) if filepath else None,
        "cmdline": truncate(mask_user_paths(cmdline), cfg.cmdline_max) if cmdline else None,
        "file_sha256": _first(alert, "sha256"),
        "prevention_policy_name": _first(alert, "prevention_policy_name"),
        "seconds_to_triaged": _first(alert, "seconds_to_triaged"),
        "seconds_to_resolved": _first(alert, "seconds_to_resolved"),
        "pattern_disposition": _as_int(_first(alert, "pattern_disposition")),
        "blocked": _blocked(details),
        "parent": _lineage(alert.get("parent_details"), cfg),
        "grandparent": _lineage(alert.get("grandparent_details"), cfg),
    }
    return {k: v for k, v in record.items() if v is not None}


def _blocked(details: Any) -> bool | None:
    """pattern_disposition_details의 차단 계열 플래그가 하나라도 true면 blocked, 아니면 detect_only.

    details가 없으면 판단 불가(None). 원래 pattern_disposition 숫자는 레코드에 따로 남긴다.
    """
    if not isinstance(details, dict):
        return None
    return any(bool(details.get(flag)) for flag in BLOCK_FLAGS)


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float)) and not isinstance(value, bool) and value not in (None, "")


def _flatten_scalars(obj: Any) -> list[Any]:
    """중첩 dict·list에서 스칼라 값만 평평하게 모은다."""
    if isinstance(obj, dict):
        out: list[Any] = []
        for value in obj.values():
            out.extend(_flatten_scalars(value))
        return out
    if isinstance(obj, list):
        out = []
        for value in obj:
            out.extend(_flatten_scalars(value))
        return out
    return [obj] if _scalar(obj) else []


def _forbidden_values(alert: dict) -> list[tuple[str, Any]]:
    """레코드에 절대 나타나면 안 되는 (경로, 원본 값) 목록을 모은다. 시험·검증용.

    - 최상위 식별자 전부(+ 끝이 `_graph_id`인 키)
    - device에서 hostname·platform_name·os_version을 뺀 나머지 전부(groups·hostinfo 등 중첩 포함)
    - parent_details·grandparent_details에서 filename·cmdline을 뺀 나머지 전부(ID·해시·사용자 정보)
    """
    forbidden: list[tuple[str, Any]] = []

    for key in FORBIDDEN_SOURCE_FIELDS:
        value = alert.get(key)
        if _scalar(value):
            forbidden.append((key, value))
    for key, value in alert.items():
        if key.endswith("_graph_id") and _scalar(value):
            forbidden.append((key, value))

    device = alert.get("device")
    if isinstance(device, dict):
        for key, value in device.items():
            if key in DEVICE_KEEP:
                continue
            for scalar in _flatten_scalars(value):
                forbidden.append((f"device.{key}", scalar))

    for parent_key in ("parent_details", "grandparent_details"):
        node = alert.get(parent_key)
        if isinstance(node, dict):
            for key, value in node.items():
                if key in LINEAGE_KEEP:
                    continue
                for scalar in _flatten_scalars(value):
                    forbidden.append((f"{parent_key}.{key}", scalar))

    return forbidden


def record_leaks(record: dict, alert: dict) -> list[str]:
    """레코드에 버려야 할 원본 값이 새어 들어갔는지 검사. 시험용.

    레코드의 모든 스칼라 값을 '원문 그대로' 모아 비교한다(JSON 이스케이프와 무관하게
    역슬래시 경로까지 잡기 위해). 반환: 유출된 (원본 경로) 목록. 비어 있으면 깨끗.
    """
    text = "\x01".join(str(v) for v in _flatten_scalars(record))
    leaks = [path for path, value in _forbidden_values(alert) if str(value) in text]

    # detection_key는 composite_id의 해시여야 하고, 원문/`ldt:` 접두사는 없어야 한다.
    for name in ("composite_id", "id"):
        raw = alert.get(name)
        if raw and str(raw) in text:
            leaks.append(f"{name}(raw)")
    return leaks


def field_paths(obj: Any, prefix: str = "") -> set[str]:
    """값은 버리고 필드 '경로'만 모은다. 목록은 `key[]`로, 중첩은 점으로 잇는다.

    N5 첫 실행에서 실제 응답 구조를 값 없이 점검하는 용도. 원문 값은 어디에도 남기지 않는다.
    """
    paths: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{prefix}.{key}" if prefix else key
            if isinstance(value, (dict, list)):
                paths |= field_paths(value, child)
            else:
                paths.add(child)
    elif isinstance(obj, list):
        child = prefix + "[]"
        if not obj:
            paths.add(child)
        for item in obj:
            if isinstance(item, (dict, list)):
                paths |= field_paths(item, child)
            else:
                paths.add(child)
    elif prefix:
        paths.add(prefix)
    return paths
