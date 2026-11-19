"""journald 등급 표시: 줄 앞에 syslog 등급 `<N>`을 붙여 WARNING·ERROR가 journald에서도 warning·err로 보이게 한다.

systemd는 서비스의 표준 출력·오류가 journal에 이어져 있으면(기본값) 줄 앞의 `<N>`을 등급으로 읽고
지운다(SyslogLevelPrefix=yes가 기본). 그래서 `journalctl -p warning`이 동작한다. 새 의존성은 없다.

터미널에서 직접 실행할 때는 `<N>`이 그대로 보이므로, 표준 오류가 실제로 journal에 이어져 있을 때만
(JOURNAL_STREAM의 장치:아이노드가 표준 오류와 같을 때) 붙인다.
"""
from __future__ import annotations

import logging
import os

# Python 등급 → syslog 등급(RFC 5424): 2 crit, 3 err, 4 warning, 6 info, 7 debug
def syslog_priority(levelno: int) -> int:
    if levelno >= logging.CRITICAL:
        return 2
    if levelno >= logging.ERROR:
        return 3
    if levelno >= logging.WARNING:
        return 4
    if levelno >= logging.INFO:
        return 6
    return 7


class SyslogPrefixFormatter(logging.Formatter):
    """모든 줄 앞에 `<N>`을 붙인다. 예외 추적처럼 여러 줄이면 줄마다 붙여 같은 등급으로 남긴다."""

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        prefix = f"<{syslog_priority(record.levelno)}>"
        return "\n".join(prefix + line for line in text.split("\n"))


def stream_is_journal(stream) -> bool:
    """stream이 systemd가 이어 준 journal 스트림인지(JOURNAL_STREAM='장치:아이노드'와 비교)."""
    expected = os.environ.get("JOURNAL_STREAM", "")
    dev, sep, ino = expected.partition(":")
    if not sep or not dev.isdigit() or not ino.isdigit():
        return False
    try:
        st = os.fstat(stream.fileno())
    except (AttributeError, OSError, ValueError):
        return False
    return st.st_dev == int(dev) and st.st_ino == int(ino)
