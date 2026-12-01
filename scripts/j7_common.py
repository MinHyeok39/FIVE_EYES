"""J7 shared code = J2 shared code (scripts/j2_common.py, sha256 996f6d8a…) with one change: keyword flags (K) are matched inside
each segment separately (the path, each query parameter name, each query parameter value), so a match never spans the query
delimiter '&' or the first '=' of a parameter. Everything else (parsing, normalization, encoders, hand features B) is the same text.

J2: request-line parsing, normalization, encoders, hand features (B) and keyword flags (K).

Every feature function takes only (method, uri). Nothing else is accepted (excluded fields, J1-J2 instruction 2-3).
"""
import math, re
from urllib.parse import quote, quote_plus, unquote, unquote_plus, parse_qsl

SEED = 20261110
REX = re.compile(r'^(?P<c_ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<c_method>\S+) (?P<c_uri>\S+)[^"]*" (?P<c_status>\d+) (?P<c_bytes>\S+) "(?P<c_referer>[^"]*)" "(?P<c_ua>[^"]*)"')
FORBIDDEN = ('useragent', 'user_agent', 'clientip', 'client', 'src_ip', 'ip', 'time', 'epoch', 'status', 'bytes', 'referer', 'host')
ML_TYPES = ['SQLi', 'XSS', 'LFI·경로 조작', '명령 주입', 'Log4j', 'SSRF', 'SSTI', '민감 파일']
PATH_SAFE = "/!$&'()*+,;=:@~"


def decode2(uri):
    """URL-decode path (unquote) and query (unquote_plus) at most twice; return (path, sep, query, passes)."""
    path, sep, query = uri.partition('?')
    passes = 0
    for _ in range(2):
        p2, q2 = unquote(path), unquote_plus(query)
        if (p2, q2) == (path, query):
            break
        path, query, passes = p2, q2, passes + 1
    return path, sep, query, passes


def normalize(uri, digits=False):
    path, sep, query, passes = decode2(uri)
    text = (path + sep + query).lower()
    if digits:
        text = re.sub(r'\d+', '0', text)
    return text


def norm_value(v):
    for _ in range(2):
        v2 = unquote_plus(v)
        if v2 == v:
            break
        v = v2
    return v.strip().lower()


def enc_path(p):
    return quote(p, safe=PATH_SAFE)


def enc_query(pairs, style):
    if style == 'plus':
        return '&'.join(quote_plus(k, safe='') + '=' + quote_plus(v, safe='') for k, v in pairs)
    return '&'.join(quote(k, safe='') + '=' + quote(v, safe="-_.!~*'()") for k, v in pairs)


def build_uri(path, pairs, style):
    uri = enc_path(path)
    return uri + ('?' + enc_query(pairs, style) if pairs else '')


# ---- B: hand features (instruction 4-3 B)
SPECIALS = [("'", 'quote1'), ('"', 'quote2'), ('<', 'lt'), ('>', 'gt'), ('(', 'lparen'), (')', 'rparen'), ('{', 'lbrace'), ('}', 'rbrace'),
            ('$', 'dollar'), ('#', 'hash'), ('%', 'percent'), (';', 'semicolon'), ('|', 'pipe'), ('`', 'backtick'), ('..', 'dotdot'), ('\\', 'backslash')]
EXT_CLASS = {'php': 'php', 'css': 'static', 'js': 'static', 'png': 'static', 'jpg': 'static', 'jpeg': 'static', 'gif': 'static', 'svg': 'static',
             'ico': 'static', 'webp': 'static', 'woff': 'static', 'woff2': 'static', 'ttf': 'static', 'map': 'static', 'txt': 'doc', 'pdf': 'doc',
             'zip': 'archive', 'tar': 'archive', 'gz': 'archive', 'tgz': 'archive', 'rar': 'archive', '7z': 'archive', 'bak': 'archive', 'old': 'archive',
             'sql': 'archive', 'xml': 'config', 'json': 'config', 'ini': 'config', 'yml': 'config', 'yaml': 'config', 'conf': 'config', 'config': 'config', 'env': 'config'}
EXTS = ['none', 'php', 'static', 'doc', 'archive', 'config', 'other']
BACKUP = re.compile(r'(\.(bak|old|orig|swp|save|backup|zip|tar|tgz|gz|rar|7z|sql|dump)|~)$')
SCHEME = re.compile(r'[a-z][a-z0-9+.-]{1,10}://')


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in __import__('collections').Counter(s).values())


def features_B(method, uri):
    path, sep, query, passes = decode2(uri)
    low_path, low_query = path.lower(), query.lower()
    text = low_path + sep + low_query
    pairs = parse_qsl(uri.partition('?')[2], keep_blank_values=True)
    values = [v for _, v in pairs]
    last = low_path.rsplit('/', 1)[-1]
    ext = last.rsplit('.', 1)[-1] if '.' in last else ''
    ext_class = 'none' if not ext else EXT_CLASS.get(ext, 'other')
    f = {'len_path': len(path), 'len_query': len(query), 'n_params': len(pairs), 'max_value_len': max((len(v) for v in values), default=0)}
    for ch, name in SPECIALS:
        f[f'cnt_{name}'] = text.count(ch)
    f['n_encoded'] = len(re.findall(r'%[0-9a-fA-F]{2}', uri))
    f['double_encoded'] = int(bool(re.search(r'%25[0-9a-fA-F]{2}', uri)))
    f['decode_passes'] = passes
    f['entropy'] = round(entropy(text), 4)
    f['path_depth'] = len([s for s in low_path.split('/') if s])
    for e in EXTS:
        f[f'ext_{e}'] = int(ext_class == e)
    f['dot_segment'] = int(bool(re.search(r'(^|/)\.[^/.]', low_path)))
    f['backup_ext'] = int(bool(BACKUP.search(low_path)))
    f['url_scheme_in_value'] = sum(bool(SCHEME.search(v.lower())) for v in values)
    m = method.upper()
    for name in ('GET', 'POST', 'HEAD'):
        f[f'method_{name}'] = int(m == name)
    f['method_other'] = int(m not in ('GET', 'POST', 'HEAD'))
    return f


# ---- K: keyword flags (human-written rules, kept separate from B so B and B+K can be compared)
KEYWORDS = {
    'kw_sql': r"union\s+(all\s+)?select|select\s.+\sfrom|\bor\b\s*'?\d+'?\s*=\s*'?\d+|'\s*or\s*'|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|information_schema|--\s*$|/\*",
    'kw_template': r'\{\{|\$\{|<%|#\{|\[\[',
    'kw_xss': r'<script|<svg|<img|<iframe|<body|javascript:|\bon[a-z]+\s*=|alert\s*\(',
    'kw_jndi': r'jndi:',
    'kw_traversal': r'\.\./|\.\.\\',
    'kw_sysfile': r'/etc/(passwd|shadow|hosts)|win\.ini|boot\.ini|/proc/self',
    'kw_cmd': r'[;|&`]\s*(id|whoami|cat|ls|uname|wget|curl|echo|ping|nc|bash|sh|sleep)\b|\$\(',
    'kw_internal_url': r'(https?|gopher|file|dict|ftp|ldap)://(127\.|localhost|0\.0\.0\.0|169\.254\.|10\.|192\.168\.|\[?::)',
    'kw_wrapper': r'php://|expect://|phar://|zip://|data:[a-z]+/',
    'kw_nullbyte': r'\x00',
    'kw_ssi': r'<!--#',
}
KW = {k: re.compile(v, re.I) for k, v in KEYWORDS.items()}


def k_segments(uri):
    """J7: the path, then each query parameter name and value (raw split on '&' and the first '='), each decoded on its own with
    the same passes as decode2 (path: unquote, query parts: unquote_plus, at most twice) and lowercased. Empty segments are dropped."""
    path, sep, query = uri.partition('?')
    raw = [(path, unquote)]
    if sep:
        for part in query.split('&'):
            name, eq, val = part.partition('=')
            raw.append((name, unquote_plus))
            if eq:
                raw.append((val, unquote_plus))
    out = []
    for s, dec in raw:
        for _ in range(2):
            s2 = dec(s)
            if s2 == s:
                break
            s = s2
        if s:
            out.append(s.lower())
    return out


def features_K(method, uri):
    """J7: a flag is 1 when its expression matches inside at least one segment of k_segments(uri)."""
    segs = k_segments(uri)
    return {k: int(any(rx.search(s) for s in segs)) for k, rx in KW.items()}


def check_feature_names(names):
    bad = [n for n in names for f in FORBIDDEN if re.search(rf'(^|_){f}($|_)', n.lower())]
    return bad
