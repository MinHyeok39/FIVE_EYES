"""Logging to standard error. Under systemd (JOURNAL_STREAM matches stderr) each line starts with the syslog priority <N>,
so journald keeps ERROR as err(3) and WARNING as warning(4) (same approach as the MDR collector). Secrets are redacted."""
import logging
import os
import re
import sys

PRIORITY = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}
_SECRET = [re.compile(r'(?i)(authorization\s*[:=]\s*)(bearer\s+)?\S+'), re.compile(r'(?i)(bearer\s+)[A-Za-z0-9._\-]+'),
           re.compile(r'(?i)("?(?:token|password|secret)"?\s*[:=]\s*"?)[^"\s,}]+')]


def redact(text):
    for p in _SECRET:
        text = p.sub(r'\1[REDACTED]', text)
    return text


def is_journal(stream):
    value = os.environ.get('JOURNAL_STREAM', '')
    try:
        dev, ino = (int(x) for x in value.split(':'))
        st = os.fstat(stream.fileno())
    except (ValueError, OSError, AttributeError):
        return False
    return st.st_dev == dev and st.st_ino == ino


class _Formatter(logging.Formatter):
    def __init__(self, journal):
        super().__init__('%(levelname)s %(message)s' if journal else '%(asctime)s %(levelname)s %(message)s')
        self.journal = journal

    def format(self, record):
        text = redact(super().format(record))
        if not self.journal:
            return text
        prio = PRIORITY.get(record.levelno, 6)
        return '\n'.join(f'<{prio}>{line}' for line in text.splitlines())


def setup(stream=None):
    stream = stream or sys.stderr
    log = logging.getLogger('fe-ml')
    log.handlers.clear()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(_Formatter(is_journal(stream)))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    return log
