"""journald 등급 표시 시험 (백로그: WARNING·ERROR가 journald에서 warning·err로 보이게)."""
import io
import logging
import os

import pytest

from collectors.falcon_alerts import __main__ as cli
from collectors.falcon_alerts.logfmt import SyslogPrefixFormatter, stream_is_journal, syslog_priority


def _record(level, msg="메시지", exc_info=None):
    return logging.LogRecord("fiveeyes.mdr.collector", level, __file__, 1, msg, (), exc_info)


@pytest.mark.parametrize("level,prio", [
    (logging.DEBUG, 7), (logging.INFO, 6), (logging.WARNING, 4),
    (logging.ERROR, 3), (logging.CRITICAL, 2),
])
def test_syslog_priority_map(level, prio):
    assert syslog_priority(level) == prio


def test_prefix_and_text_unchanged():
    fmt = SyslogPrefixFormatter(cli.LOG_FORMAT)
    plain = logging.Formatter(cli.LOG_FORMAT)
    for level, prio in ((logging.WARNING, 4), (logging.ERROR, 3), (logging.INFO, 6)):
        rec = _record(level, "일시 오류(token 네트워크 오류)")
        out = fmt.format(rec)
        assert out.startswith(f"<{prio}>")
        # journald가 <N>을 지우면 지금과 같은 줄이 남는다(운영 grep '주기 완료' 등 그대로).
        assert out[len(f"<{prio}>"):] == plain.format(rec)


def test_multiline_exception_every_line_prefixed():
    fmt = SyslogPrefixFormatter(cli.LOG_FORMAT)
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        import sys
        rec = _record(logging.ERROR, "예상치 못한 오류 — 이번 주기 건너뜀", sys.exc_info())
    lines = fmt.format(rec).split("\n")
    assert len(lines) > 2
    assert all(line.startswith("<3>") for line in lines)


def test_stream_is_journal_matches_dev_ino(tmp_path, monkeypatch):
    path = tmp_path / "s"
    with open(path, "w") as fh:
        st = os.fstat(fh.fileno())
        monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino}")
        assert stream_is_journal(fh)
        monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino + 1}")
        assert not stream_is_journal(fh)
        monkeypatch.setenv("JOURNAL_STREAM", "garbage")
        assert not stream_is_journal(fh)
        monkeypatch.delenv("JOURNAL_STREAM")
        assert not stream_is_journal(fh)
    assert not stream_is_journal(io.StringIO())  # fileno 없음


def _handler_after_setup(journal):
    cli._setup_logging(False, journal=journal)
    root = logging.getLogger()
    return root.handlers[0]


def test_setup_logging_terminal_has_no_prefix(monkeypatch):
    monkeypatch.delenv("JOURNAL_STREAM", raising=False)
    h = _handler_after_setup(None)
    assert not isinstance(h.formatter, SyslogPrefixFormatter)
    assert not h.format(_record(logging.WARNING)).startswith("<")


def test_setup_logging_journal_prefix_and_redaction_kept():
    h = _handler_after_setup(True)
    assert isinstance(h.formatter, SyslogPrefixFormatter)
    rec = _record(logging.WARNING, "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789")
    assert h.filter(rec)
    out = h.format(rec)
    assert out.startswith("<4>")
    assert "abcdefghijklmnopqrstuvwxyz0123456789" not in out
