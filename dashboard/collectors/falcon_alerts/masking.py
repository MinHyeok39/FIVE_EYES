"""마스킹. (1) 로그에서 비밀값 가리기, (2) 명령줄·경로의 사용자 폴더명 가리기."""
from __future__ import annotations

import logging
import re

USER_MASK = "***"

# 사용자 폴더명: Windows C:\Users\<이름>\, UNC \Users\<이름>\, *nix /home/<이름>/, mac /Users/<이름>/
# 폴더 '이름' 한 구간만 가리고 나머지 경로는 남긴다.
_USER_PATH_PATTERNS = [
    re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/]+)"),
    re.compile(r"(?i)(\\Users\\)([^\\/]+)"),
    re.compile(r"(/home/)([^/]+)"),
    re.compile(r"(/Users/)([^/]+)"),
    re.compile(r"(?i)(\\Documents and Settings\\)([^\\/]+)"),
]

# 로그 비밀값: Authorization 헤더, Bearer 토큰, access_token/secret JSON 값, client_secret
_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer\s+)?\S+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+"),
    re.compile(r'(?i)("?(?:access_token|client_secret|client_id|refresh_token)"?\s*[:=]\s*"?)[^"\s,}]+'),
]
_SECRET_REPLACEMENT = r"\1[REDACTED]"


def mask_user_paths(text: str | None) -> str | None:
    """경로 안 사용자 폴더명을 가린다. 값이 없으면 그대로 돌려준다."""
    if not text:
        return text
    masked = text
    for pattern in _USER_PATH_PATTERNS:
        masked = pattern.sub(lambda m: m.group(1) + USER_MASK, masked)
    return masked


def redact_secrets(text: str) -> str:
    """로그 문자열에서 토큰·시크릿으로 보이는 부분을 가린다."""
    out = text
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub(_SECRET_REPLACEMENT, out)
    return out


def truncate(text: str | None, limit: int) -> str | None:
    if text is None:
        return None
    if len(text) <= limit:
        return text
    return text[:limit] + "…[truncated]"


class RedactingFilter(logging.Filter):
    """모든 로그 레코드 메시지에 redact_secrets를 적용한다."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        record.msg = redact_secrets(msg)
        record.args = ()
        return True
