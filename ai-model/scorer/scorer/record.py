"""Request line parsing, the single exclusion rule, masking, length limits and the dashboard event_key.

Parsing uses j2_common.REX unchanged (the same expression as the J1/J4 extraction the model was built from).
"""
import hashlib
import unicodedata
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

from . import config as C

KST = timezone(timedelta(hours=9))
SENSITIVE = ('password', 'passwd', 'pwd', 'token', 'key', 'secret', 'session', 'auth', 'otp')
MASK = '***'


def parse(rex, raw):
    m = rex.match(raw)
    if not m:
        return None
    return {'src': m.group('c_ip'), 'method': m.group('c_method'), 'uri': m.group('c_uri'), 'ua': m.group('c_ua')}


def is_dummy(p):
    """The only exclusion (팀장 결정): Apache's internal dummy connection, 127.0.0.1 'OPTIONS *'."""
    return (p is not None and p['src'] == '127.0.0.1' and p['method'] == 'OPTIONS' and p['uri'] == '*'
            and '(internal dummy connection)' in p['ua'])


def decode_name(name):
    for _ in range(2):
        nxt = unquote_plus(name)
        if nxt == name:
            break
        name = nxt
    return name.lower()


def is_sensitive(name):
    n = decode_name(name)
    return any(k in n for k in SENSITIVE)


def strip_controls(s):
    return ''.join(ch for ch in s if unicodedata.category(ch)[0] != 'C')


def mask_query(query):
    if not query:
        return query
    parts = []
    for part in query.split('&'):
        name, eq, _ = part.partition('=')
        parts.append(name + '=' + MASK if eq and is_sensitive(name) else part)
    return '&'.join(parts)


def sensitive_values(query):
    """Raw and decoded forms (3 characters or more) of sensitive parameter values, for leak scrubbing."""
    out = set()
    for part in (query or '').split('&'):
        name, eq, val = part.partition('=')
        if eq and val and is_sensitive(name):
            cur = val
            for _ in range(3):
                for form in (cur, cur.lower()):
                    if len(form) >= 3:
                        out.add(form)
                nxt = unquote_plus(cur)
                if nxt == cur:
                    break
                cur = nxt
    return out


def limit(text, maxlen):
    return (text, False) if len(text) <= maxlen else (text[:maxlen], True)


def path_query(uri):
    """Masked, control-free, length-limited path and query: (path, path_truncated, query, query_truncated)."""
    path, _, query = uri.partition('?')
    path, pt = limit(strip_controls(path), C.PATH_MAX)
    query, qt = limit(strip_controls(mask_query(query)), C.QUERY_MAX)
    return path, pt, query, qt


def make_event_key(index, epoch, raw):
    """Same as five-eyes/backend/app/tickets.py make_event_key (checked by the tests against that file)."""
    return f'v1.{index}.{int(float(epoch))}.{hashlib.sha256(raw.encode()).hexdigest()}'


def kst(epoch):
    return datetime.fromtimestamp(int(epoch), KST).isoformat(timespec='seconds')


def band(risk):
    if risk is None:
        return None
    return 'suspect' if risk >= C.THRESHOLD else 'ref' if risk >= C.REF_LOW else 'low'
