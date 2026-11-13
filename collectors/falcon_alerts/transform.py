"""알림 → 최소 수집 레코드. 허용 목록 방식: 남길 필드만 꺼내고 나머지는 전부 버린다."""
from __future__ import annotations

import hashlib
from typing import Any

from .masking import mask_user_paths, truncate

SCHEMA = "fiveeyes.mdr.alert.v1"

# 절대 저장하지 않는 원본 필드(허용 목록이 1차 방어, 이 집합은 시험·문서용 2차 확인).
FORBIDDEN_SOURCE_FIELDS = (
    "cid", "aid", "agent_id", "device_id", "sensor_id",
    "local_ip", "external_ip", "falcon_host_link",
    "user_name", "username", "user_id", "logon_domain",
    "md5", "filepath", "device", "composite_id",
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _first(alert: dict, *names: str) -> Any:
    for name in names:
        value = alert.get(name)
        if value not in (None, ""):
            return value
    return None


def detection_key(alert: dict) -> str | None:
    """중복 제거·근거 키: composite_id의 sha256. composite_id 원문은 저장하지 않는다."""
    composite = _first(alert, "composite_id", "id")
    return _sha256(str(composite)) if composite else None


def to_record(alert: dict, cfg) -> dict:
    """하나의 Falcon 알림을 허용 필드만 담은 적재 레코드로 바꾼다.

    명령줄·파일 경로 안의 사용자 폴더명은 마스킹한다. user_name·로컬 IP·외부 IP·
    콘솔 링크·CID·AID·composite_id 원문은 절대 담지 않는다.
    """
    key = detection_key(alert)
    disposition = _first(alert, "pattern_disposition_description", "disposition_description", "disposition")
    severity = _first(alert, "severity")
    filename = _first(alert, "filename")

    record = {
        "schema": SCHEMA,
        "detection_key": key,
        "created_timestamp": _first(alert, "created_timestamp"),
        "updated_timestamp": _first(alert, "updated_timestamp"),
        "severity": int(severity) if isinstance(severity, (int, float, str)) and str(severity).isdigit() else severity,
        "severity_name": _first(alert, "severity_name"),
        "tactic": _first(alert, "tactic"),
        "technique": _first(alert, "technique"),
        "technique_id": _first(alert, "technique_id"),
        "detection_name": _first(alert, "display_name", "name", "detection_name"),
        "description": truncate(_first(alert, "description"), cfg.description_max),
        "hostname": _first(alert, "hostname", "device_hostname"),
        "filename": mask_user_paths(filename) if filename else None,
        "file_sha256": _first(alert, "sha256"),
        # 마스킹을 먼저 하고 자른다: 잘린 꼬리에 가려지지 않은 사용자 폴더명이 남지 않게.
        "cmdline": truncate(mask_user_paths(_first(alert, "cmdline", "command_line")), cfg.cmdline_max),
        "status": _first(alert, "status"),
        "disposition": disposition,
        "blocked": _blocked(disposition),
    }
    return {k: v for k, v in record.items() if v is not None}


def _blocked(disposition: Any) -> bool | None:
    if not disposition:
        return None
    text = str(disposition).lower()
    # 부정 표현을 먼저 본다("not blocked", "detection only"에 'block'이 들어 있어 순서가 중요).
    if "not blocked" in text or "allow" in text or "detection only" in text or "detect only" in text or "report only" in text:
        return False
    if "block" in text or "prevent" in text or "quarantin" in text or "kill" in text:
        return True
    return None


def record_leaks(record: dict, alert: dict) -> list[str]:
    """레코드(직렬화된 JSON 문자열 포함)에 버려야 할 원본 값이 새어 들어갔는지 검사. 시험용.

    반환: 유출된 (원본 필드명) 목록. 비어 있으면 깨끗.
    """
    import json

    blob = json.dumps(record, ensure_ascii=False)
    leaks = []
    for name in FORBIDDEN_SOURCE_FIELDS:
        value = alert.get(name)
        if value in (None, ""):
            continue
        if str(value) in blob:
            leaks.append(name)
    # detection_key는 composite_id의 해시여야 하고, 원문 자체는 없어야 한다.
    composite = alert.get("composite_id")
    if composite and str(composite) in blob:
        leaks.append("composite_id(raw)")
    return leaks
