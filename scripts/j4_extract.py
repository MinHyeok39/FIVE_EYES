#!/usr/bin/env python3
"""J4-1: extract the real normal-user traffic (User-Agent FIVE-EYES-NORMAL-N1/1) for the four approved runs.

Read-only Splunk as soc_api, one search at a time (same safety rules as j1_snapshot.py, as a new file):
  - credentials (SPLUNK_URL, SPLUNK_TOKEN, SPLUNK_CA_BUNDLE) are read from five-eyes/backend/.env into memory only,
    never printed or stored
  - whoami must be soc_api with only soc_reader, ~/fe-ml/.splunk.lock is held for the whole run
  - every search has absolute earliest (inclusive) / latest (exclusive) epochs; 14-day window and 30-day lookback checked
  - retryable failures (quota, 5xx, connection, timeout): wait 30 s, at most 3 retries; permission/FATAL: stop at once
Per run: export (Q-a) and stats count (Q-b) over the same range. Pass only when
  exported rows == counted rows, and the N1 row count and N1 status distribution equal the approved values,
  both from the export (parsed locally) and from the count search. Otherwise stop at once; the range is never changed.

N1 rule (team lead, 2026-11-23 2nd approval): the User-Agent ends with ' FIVE-EYES-NORMAL-N1/1' (one space, then the marker;
the generator appends it to the browser's default User-Agent). Every row in a run window must be N1 (non-N1 rows = 0).
User-Agent strings are printed per run (stderr) for the report; data files keep only the class.
Request lines are parsed from _raw with j2_common.REX and normalized with j2_common.normalize (same as J2).
Stored per row: run, date, time, epoch, method, uri, protocol, status, bytes, ua_class, excluded_reason.
Not stored: _raw, client IP, referer, User-Agent text.

Outputs (data/j4): real_normal_n1.csv, extract_runs.csv, forbidden_hits.csv, extract_report.json
Run: nice -n 19 /usr/bin/python3 -I scripts/j4_extract.py      (the venv has no requests)
Exit: 0 ok | 2 stop (count mismatch, account, permission) | 3 stop after retries | 4 disk | 5 written, but forbidden-input
      or test-set overlap is not 0 | 6 a public IPv4 address found in a request line (nothing written)
"""
import collections, csv, datetime as dt, fcntl, ipaddress, json, os, re, shutil, sys, time
from urllib.parse import unquote, parse_qsl
import requests

sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
from j2_common import REX, normalize, norm_value

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
ENV = '/home/five/five-eyes/backend/.env'
KEYS = ('SPLUNK_URL', 'SPLUNK_TOKEN', 'SPLUNK_CA_BUNDLE')
LOCK = os.path.expanduser('~/fe-ml/.splunk.lock')
OUT = 'data/j4'
MAX_WINDOW = 14 * 86400
LOOKBACK = 30 * 86400
TIMEOUT = 115
RETRY_WAIT = 30
RETRIES = 3
MIN_FREE_MB = 7000
KST = dt.timezone(dt.timedelta(hours=9))
CLIENT = '10.10.10.102'
N1_UA = 'FIVE-EYES-NORMAL-N1/1'
N1_SUFFIX = ' ' + N1_UA

# Approved windows (team lead, 2026-11-23): generator start/end on the normal-user VM, earliest inclusive, latest exclusive.
# Runs 1-2: the approved search plan adds 1 s to the end so the end second is included. Pass = these N1 counts.
RUNS = [
    dict(run=1, start='2026-11-19 10:27:46', end='2026-11-19 10:41:17', n1=685, status={'200': 685}),
    dict(run=2, start='2026-11-19 10:49:25', end='2026-11-19 11:01:29', n1=790, status={'200': 789, '404': 1}),
    dict(run=3, start='2026-11-23 11:23:18', end='2026-11-23 11:35:48', n1=1061, status={'200': 1057, '206': 2, '404': 2}),
    dict(run=4, start='2026-11-23 12:44:59', end='2026-11-23 12:58:30', n1=949, status={'200': 948, '404': 1}),
]

REX_SPL = next(line for line in open('spl/03_web_raw.spl').read().splitlines() if line.startswith('| rex field=_raw'))
Q_EXPORT = (f'search index=fiveeyes_web sourcetype=access_combined clientip={CLIENT}\n'
            f'{REX_SPL}\n'
            '| eval epoch=_time\n'
            '| table epoch clientip method uri status useragent c_ip c_method c_uri c_status c_ua _raw\n'
            '| sort 0 epoch')
Q_COUNT = (f'search index=fiveeyes_web sourcetype=access_combined clientip={CLIENT}\n'
           f'{REX_SPL}\n'
           f'| eval n1=if(match(c_ua, "{N1_SUFFIX}$"),"N1","other")\n'
           '| fillnull value="parse_fail" c_status\n'
           '| stats count by n1 c_status')
PROTO = re.compile(r'^\S+ \S+ \S+ \[[^\]]+\] "\S+ \S+ (?P<proto>[^"]*)"')
IPV4 = re.compile(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])')

# Forbidden inputs (spec 5-2), searched on the decoded request line (j2_common.normalize: decoded twice, lowercase)
FORBIDDEN_LINE = [
    ('F03 \'"', r'\'"'),
    ("F04 ' or", r"'\s*or\b"),
    ('F05 --', r'--'),
    ('F06 union select', r'union\s+(all\s+)?select'),
    ('F07 <script', r'<script'),
    ('F08 onerror=', r'onerror\s*='),
    ('F09 {{', r'\{\{'),
    ('F10 ${', r'\$\{'),
    ('F11 <%', r'<%'),
    ('F12 ../', r'\.\./'),
    ('F13 /etc/passwd', r'/etc/passwd'),
    ('F14 127.0.0.1', r'127\.0\.0\.1'),
    ('F15 localhost', r'localhost'),
    ('F16 169.254.169.254', r'169\.254\.169\.254'),
    ('F17 /admin', r'/admin'),
    ('F18 /.env', r'/\.env'),
    ('F19 /.git', r'/\.git'),
    ('F20 /wp-login.php', r'/wp-login\.php'),
    ('F21 /phpinfo.php', r'/phpinfo\.php'),
]
FORBIDDEN_RX = [(name, re.compile(rx)) for name, rx in FORBIDDEN_LINE]
FORBIDDEN_NAMES = ['F01 따옴표만 있는 값', 'F02 따옴표로 끝나는 값'] + [n for n, _ in FORBIDDEN_LINE]


class Stop(Exception):
    """Do not retry."""


class Retry(Exception):
    """Worth another attempt."""


QUOTA = re.compile(r'concurren|quota|maximum number|limit of|too many|disk usage', re.I)
PERM = re.compile(r'permission|not authori[sz]ed|unauthori[sz]ed|forbidden|insufficient|\brole\b|restricted|capabilit', re.I)


def env():
    values = {}
    with open(ENV) as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, value = line.split('=', 1)
            key = key.strip()
            if key in KEYS:
                values[key] = value.strip().strip('"\'')
    missing = [k for k in ('SPLUNK_URL', 'SPLUNK_TOKEN') if not values.get(k)]
    if missing:
        sys.exit(f'refused: missing {missing} in .env')
    return values


def session():
    values = env()
    s = requests.Session()
    s.trust_env = False
    s.verify = values.get('SPLUNK_CA_BUNDLE') or True
    s.headers['Authorization'] = 'Bearer ' + values['SPLUNK_TOKEN']
    return s, values['SPLUNK_URL'].rstrip('/')


def whoami(s, url):
    r = s.get(url + '/services/authentication/current-context', params={'output_mode': 'json'}, timeout=15)
    if r.status_code != 200:
        raise Stop(f'whoami HTTP {r.status_code}')
    c = r.json()['entry'][0]['content']
    who = {'username': c.get('username'), 'roles': c.get('roles')}
    print(json.dumps(who, ensure_ascii=False), file=sys.stderr)
    if who['username'] != 'soc_api' or list(who['roles'] or []) != ['soc_reader']:
        raise Stop('account is not soc_api with only soc_reader')
    return who


def classify(status, texts, types):
    joined = ' | '.join(texts)
    if QUOTA.search(joined):
        return Retry
    if status in (401, 403) or PERM.search(joined) or 'FATAL' in types:
        return Stop
    if status is None or status >= 500 or status == 200:
        return Retry
    return Stop


def run_once(s, url, spl, earliest, latest):
    started = time.time()
    rows, messages = [], []
    try:
        with s.post(url + '/services/search/jobs/export', data={
            'search': spl, 'earliest_time': str(earliest), 'latest_time': str(latest), 'output_mode': 'json',
        }, stream=True, timeout=(5, TIMEOUT)) as r:
            if r.status_code != 200:
                text = r.text[:400]
                raise classify(r.status_code, [text], set())(f'HTTP {r.status_code}: {text}')
            for line in r.iter_lines(decode_unicode=True):
                if time.time() - started > TIMEOUT:
                    raise Retry(f'over {TIMEOUT}s, connection closed')
                if not line or not line.strip():
                    continue
                item = json.loads(line)
                messages += item.get('messages', []) or []
                if item.get('result') is not None and not item.get('preview'):
                    rows.append(item['result'])
    except requests.RequestException as error:
        raise Retry(f'{type(error).__name__}: {str(error)[:200]}')
    bad = [m for m in messages if m.get('type') in ('ERROR', 'FATAL', 'WARN')]
    if bad:
        texts = [f"{m.get('type')}: {str(m.get('text'))[:300]}" for m in bad]
        raise classify(200, texts, {m.get('type') for m in bad})(' / '.join(texts))
    return rows, round(time.time() - started, 2)


def run(s, url, spl, earliest, latest, label, log):
    if latest - earliest > MAX_WINDOW:
        raise Stop('window over 14 days')
    if earliest < time.time() - LOOKBACK:
        raise Stop('earliest older than 30 days (range not changed)')
    for attempt in range(1, RETRIES + 2):
        try:
            rows, secs = run_once(s, url, spl, earliest, latest)
            log.append(dict(label=label, earliest=earliest, latest=latest, attempt=attempt, rows=len(rows), seconds=secs,
                            started_kst=kst(time.time() - secs), result='ok'))
            return rows, secs, attempt
        except Retry as error:
            log.append(dict(label=label, earliest=earliest, latest=latest, attempt=attempt, result=f'retryable: {str(error)[:200]}'))
            print(f'  {label} attempt {attempt} failed (retryable): {error}', file=sys.stderr)
            if attempt > RETRIES:
                raise
            time.sleep(RETRY_WAIT)


def kst(epoch, fmt='%Y-%m-%d %H:%M:%S'):
    return dt.datetime.fromtimestamp(float(epoch), KST).strftime(fmt)


def epoch_of(text):
    return int(dt.datetime.strptime(text, '%Y-%m-%d %H:%M:%S').replace(tzinfo=KST).timestamp())


def template(path):
    """J1 path template (scripts/j1_inventory.py template())."""
    segs = []
    for seg in path.split('/'):
        if re.fullmatch(r'\d+', seg):
            seg = '{n}'
        elif re.fullmatch(r'[0-9a-fA-F]{16,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', seg):
            seg = '{id}'
        else:
            seg = re.sub(r'\d{4,}', '{n}', seg)
        segs.append(seg)
    return '/'.join(segs)


def line_key(method, uri, digits):
    """J2 comparison key (scripts/j2_build_data.py line_key())."""
    return method.upper() + ' ' + normalize(uri, digits=digits)


def ua_class(ua):
    if ua.endswith(N1_SUFFIX):
        return 'N1'
    for marker, name in (('FIVE-EYES-NORMAL-TEST', 'TEST'), ('FIVE-EYES-NORMAL-P0', 'P0'), ('FIVE-EYES-NORMAL-', 'NORMAL-other')):
        if marker in ua:
            return name
    return 'other'


def forbidden(method, uri):
    text = normalize(uri)
    values = [norm_value(v) for _, v in parse_qsl(uri.partition('?')[2], keep_blank_values=True)]
    hits = []
    if any(v and re.fullmatch(r'[\'"]+', v) for v in values):
        hits.append('F01 따옴표만 있는 값')
    if any(v.endswith(("'", '"')) for v in values):
        hits.append('F02 따옴표로 끝나는 값')
    hits += [name for name, rx in FORBIDDEN_RX if rx.search(text)]
    return hits


def public_ipv4(uri):
    found = []
    for m in IPV4.finditer(unquote(unquote(uri))):
        try:
            ip = ipaddress.IPv4Address(m.group(1))
        except ValueError:
            continue
        if ip.is_global:
            found.append(m.group(1))
    return found


def main():
    os.makedirs(OUT, mode=0o700, exist_ok=True)
    started = time.time()
    report = dict(started_kst=kst(started), client=CLIENT, n1_user_agent=N1_UA, spl_export=Q_EXPORT, spl_count=Q_COUNT,
                  earliest_inclusive=True, latest_exclusive=True, runs=[], searches=[])
    free = shutil.disk_usage('/').free // 2**20
    report['root_free_mb'] = free
    if free < MIN_FREE_MB:
        print(f'STOP: root free {free} MB', file=sys.stderr)
        return 4
    rows_out, status, code = [], 'ok', 0
    with open(LOCK, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        s, url = session()
        try:
            report['whoami'] = whoami(s, url)
            for spec in RUNS:
                earliest, latest = epoch_of(spec['start']), epoch_of(spec['end'])
                label = f"run{spec['run']}"
                exported, secs_e, att_e = run(s, url, Q_EXPORT, earliest, latest, f'{label} export', report['searches'])
                counted, secs_c, att_c = run(s, url, Q_COUNT, earliest, latest, f'{label} count', report['searches'])
                count_total = sum(int(r['count']) for r in counted)
                count_n1 = sum(int(r['count']) for r in counted if r.get('n1') == 'N1')
                count_n1_status = {r['c_status']: int(r['count']) for r in counted if r.get('n1') == 'N1'}
                parsed = []
                diff = collections.Counter()
                ua_kinds = collections.Counter(r.get('c_ua') or '(rex fail)' for r in exported)
                count_non_n1 = count_total - count_n1
                for r in exported:
                    raw = r.get('_raw', '')
                    m, p = REX.search(raw), PROTO.search(raw)
                    if not m:
                        parsed.append(dict(epoch=r['epoch'], parse='fail'))
                        diff['local_rex_fail'] += 1
                        continue
                    g = m.groupdict()
                    for local, spl_field in (('c_ip', 'c_ip'), ('c_method', 'c_method'), ('c_uri', 'c_uri'), ('c_status', 'c_status'), ('c_ua', 'c_ua')):
                        if g[local] != r.get(spl_field):
                            diff[f'{local}: local REX != SPL rex'] += 1
                    for local, auto in (('c_ip', 'clientip'), ('c_method', 'method'), ('c_uri', 'uri'), ('c_status', 'status'), ('c_ua', 'useragent')):
                        if g[local] != r.get(auto):
                            diff[f'{local}: local REX != Splunk field {auto}'] += 1
                    cls = ua_class(g['c_ua'])
                    reason = ''
                    if g['c_method'].upper() == 'OPTIONS' and g['c_uri'] == '*':
                        reason = 'options_star'
                    elif cls != 'N1':
                        reason = f'ua_{cls}'
                    elif g['c_ip'] != CLIENT:
                        reason = 'client_mismatch'
                    parsed.append(dict(epoch=r['epoch'], parse='ok', method=g['c_method'], uri=g['c_uri'], protocol=p.group('proto') if p else '',
                                       status=g['c_status'], bytes=g['c_bytes'], ua_class=cls, excluded_reason=reason))
                n1 = [x for x in parsed if x['parse'] == 'ok' and x['excluded_reason'] == '']
                n1_status = dict(sorted(collections.Counter(x['status'] for x in n1).items()))
                checks = dict(export_eq_count=len(exported) == count_total, export_n1_eq_expected=len(n1) == spec['n1'],
                              export_non_n1_zero=len(exported) - len(n1) == 0, count_non_n1_zero=count_non_n1 == 0,
                              count_n1_eq_expected=count_n1 == spec['n1'], export_status_eq_expected=n1_status == spec['status'],
                              count_status_eq_expected=dict(sorted(count_n1_status.items())) == spec['status'])
                record = dict(run=spec['run'], start_kst=spec['start'], end_kst_exclusive=spec['end'], earliest=earliest, latest=latest,
                              exported=len(exported), counted=count_total, export_n1=len(n1), count_n1=count_n1, expected_n1=spec['n1'],
                              export_non_n1=len(exported) - len(n1), count_non_n1=count_non_n1, ua_distinct=len(ua_kinds),
                              ua_kind_counts_by_class=dict(collections.Counter(ua_class(u) for u in ua_kinds.elements())),
                              export_n1_status=n1_status, count_n1_status=count_n1_status, expected_status=spec['status'],
                              excluded=dict(collections.Counter(x.get('excluded_reason') or ('parse_fail' if x['parse'] != 'ok' else '') for x in parsed
                                                                if x['parse'] != 'ok' or x['excluded_reason'])),
                              ua_classes=dict(collections.Counter(x.get('ua_class', 'parse_fail') for x in parsed)),
                              field_diff=dict(diff), checks=checks, attempts=dict(export=att_e, count=att_c), seconds=dict(export=secs_e, count=secs_c))
                report['runs'].append(record)
                print(f"{label} exported={len(exported)} counted={count_total} n1(export/count/expected)={len(n1)}/{count_n1}/{spec['n1']} "
                      f"status_export={n1_status} status_count={count_n1_status} checks_ok={all(checks.values())} attempts={att_e}/{att_c}",
                      file=sys.stderr)
                for ua, n in ua_kinds.most_common():
                    print(f"  {label} UA x{n} [{ua_class(ua)}]: {ua}", file=sys.stderr)
                if not all(checks.values()):
                    status, code = f'stop: run {spec["run"]} checks failed {[k for k, v in checks.items() if not v]}', 2
                    break
                for x in parsed:
                    x['run'] = spec['run']
                rows_out.extend(parsed)
        except Stop as error:
            status, code = f'stop: {error}', 2
        except Retry as error:
            status, code = f'stop after {RETRIES} retries: {error}', 3
    report['status'] = status
    report['finished_kst'] = kst(time.time())
    if code:
        json.dump(report, open(f'{OUT}/extract_report.failed.json', 'w'), ensure_ascii=False, indent=1)
        print(f'status={status} (nothing but extract_report.failed.json written)', file=sys.stderr)
        return code

    # ---- public IPv4 guard (nothing is written if a request line holds a public address)
    pub = sum(bool(public_ipv4(x['uri'])) for x in rows_out if x['parse'] == 'ok')
    report['public_ipv4_rows'] = pub
    if pub:
        report['status'] = 'stop: public IPv4 address in request lines (rows not written)'
        json.dump(report, open(f'{OUT}/extract_report.failed.json', 'w'), ensure_ascii=False, indent=1)
        print(f'STOP: {pub} rows hold a public IPv4 address; nothing written', file=sys.stderr)
        return 6

    # ---- row ids and the N1 set
    for i, x in enumerate(sorted(rows_out, key=lambda x: (float(x['epoch']), x['run'])), 1):
        x['row_id'] = i
    rows_out.sort(key=lambda x: x['row_id'])
    n1 = [x for x in rows_out if x['parse'] == 'ok' and x['excluded_reason'] == '']

    # ---- per-run table (N1 rows)
    def stats(rr):
        out = dict(rows=len(rr), status=dict(sorted(collections.Counter(x['status'] for x in rr).items())),
                   methods=dict(collections.Counter(x['method'] for x in rr)),
                   unique_lines_digits_keep=len({line_key(x['method'], x['uri'], False) for x in rr}),
                   unique_lines_digits_replace=len({line_key(x['method'], x['uri'], True) for x in rr}),
                   path_templates=len({(x['method'], template(unquote(x['uri'].split('?', 1)[0]))) for x in rr}),
                   rows_with_query=sum('?' in x['uri'] for x in rr),
                   rows_with_single_quote=sum("'" in normalize(x['uri']) for x in rr),
                   unique_lines_with_single_quote=len({line_key(x['method'], x['uri'], False) for x in rr if "'" in normalize(x['uri'])}))
        if rr:
            out.update(first_kst=kst(min(float(x['epoch']) for x in rr)), last_kst=kst(max(float(x['epoch']) for x in rr)))
        return out

    table = []
    for spec in RUNS:
        table.append(dict(group=f"run{spec['run']}", date=spec['start'][:10], **stats([x for x in n1 if x['run'] == spec['run']])))
    for date in sorted({spec['start'][:10] for spec in RUNS}):
        runs = {spec['run'] for spec in RUNS if spec['start'].startswith(date)}
        table.append(dict(group=f'date {date}', date=date, **stats([x for x in n1 if x['run'] in runs])))
    table.append(dict(group='total', date='', **stats(n1)))
    report['table'] = table
    report['top_templates'] = collections.Counter(f"{x['method']} {template(unquote(x['uri'].split('?', 1)[0]))}" for x in n1).most_common(40)

    # ---- forbidden inputs (spec 5-2)
    hits = []
    for x in n1:
        h = forbidden(x['method'], x['uri'])
        if h:
            hits.append(dict(row_id=x['row_id'], run=x['run'], time_kst=kst(x['epoch']), method=x['method'], uri=x['uri'],
                             decoded=normalize(x['uri']), patterns=' | '.join(h)))
    report['forbidden'] = dict(patterns=dict(F01=r"값 전체가 ['\"]+ (값은 parse_qsl 뒤 norm_value)", F02="값이 ' 또는 \" 로 끝남",
                                             **{n.split()[0]: rx for n, rx in FORBIDDEN_LINE}),
                               searched='j2_common.normalize(uri): 경로 unquote·쿼리 unquote_plus 최대 2회, 소문자',
                               rows_hit=len(hits), unique_lines_hit=len({(h['method'], h['decoded']) for h in hits}),
                               by_pattern={n: sum(n in h['patterns'] for h in hits) for n in FORBIDDEN_NAMES})

    # ---- request lines equal to the existing test sets (J2 dataset; T_hardneg = T_hardneg_cand with verdict 정상/보류)
    ds = list(csv.DictReader(open('data/j2/dataset.csv')))
    review = list(csv.DictReader(open('data/j1/hardneg_review.csv', encoding='utf-8-sig')))
    verdict = {r['형태 ID']: r['판정(정상/정상 아님/보류)'] for r in review}
    sets = collections.defaultdict(list)
    for r in ds:
        name = r['set']
        if name == 'T_hardneg_cand':
            name = {'정상': 'T_hardneg', '보류': 'T_hardneg_hold'}.get(verdict.get(r['group']), 'T_hardneg_other')
        sets[name].append(r)
    gate_sets = ['T_artex', 'T_hardneg', 'T_hardneg_hold']
    ref_sets = ['T_artex_ref', 'T_browser', 'T_browser_ref', 'B_syn', 'A_pub']
    overlap = {}
    for name in gate_sets + ref_sets:
        per = dict(set_rows=len(sets[name]))
        for digits in (False, True):
            keys = {line_key(r['method'], r['uri'], digits) for r in sets[name]}
            tag = 'digits_replace' if digits else 'digits_keep'
            hit_rows = [x for x in n1 if line_key(x['method'], x['uri'], digits) in keys]
            per[tag] = dict(n1_rows=len(hit_rows), n1_unique_lines=len({line_key(x['method'], x['uri'], digits) for x in hit_rows}),
                            by_run=dict(collections.Counter(x['run'] for x in hit_rows)),
                            examples=sorted({line_key(x['method'], x['uri'], digits) for x in hit_rows})[:15])
        overlap[name] = per
    report['test_overlap'] = dict(gate=gate_sets, reference=ref_sets, sets=overlap,
                                  note='gate: 기대값 0. reference: 2단계 구성 제안용 참고(T_browser는 89건, id 184 포함)')
    gate_total = sum(overlap[n][k]['n1_rows'] for n in gate_sets for k in ('digits_keep', 'digits_replace'))

    # ---- write
    cols = ['row_id', 'run', 'date_kst', 'time_kst', 'epoch', 'method', 'uri', 'protocol', 'status', 'bytes', 'ua_class', 'excluded_reason']
    with open(f'{OUT}/real_normal_n1.csv', 'w', newline='') as handle:
        w = csv.DictWriter(handle, fieldnames=cols)
        w.writeheader()
        for x in rows_out:
            if x['parse'] != 'ok':
                w.writerow(dict(row_id=x['row_id'], run=x['run'], date_kst=kst(x['epoch'], '%Y-%m-%d'), time_kst=kst(x['epoch'], '%H:%M:%S'),
                                epoch=x['epoch'], excluded_reason='parse_fail'))
                continue
            w.writerow(dict(row_id=x['row_id'], run=x['run'], date_kst=kst(x['epoch'], '%Y-%m-%d'), time_kst=kst(x['epoch'], '%H:%M:%S'),
                            epoch=x['epoch'], method=x['method'], uri=x['uri'], protocol=x['protocol'], status=x['status'], bytes=x['bytes'],
                            ua_class=x['ua_class'], excluded_reason=x['excluded_reason']))
    flat = [dict(group=t['group'], date=t['date'], rows=t['rows'], status=' '.join(f'{k}:{v}' for k, v in t['status'].items()),
                 unique_lines_digits_keep=t['unique_lines_digits_keep'], unique_lines_digits_replace=t['unique_lines_digits_replace'],
                 path_templates=t['path_templates'], rows_with_query=t['rows_with_query'], rows_with_single_quote=t['rows_with_single_quote'],
                 unique_lines_with_single_quote=t['unique_lines_with_single_quote'], first_kst=t.get('first_kst', ''), last_kst=t.get('last_kst', ''))
            for t in table]
    with open(f'{OUT}/extract_runs.csv', 'w', newline='') as handle:
        w = csv.DictWriter(handle, fieldnames=list(flat[0]))
        w.writeheader()
        w.writerows(flat)
    with open(f'{OUT}/forbidden_hits.csv', 'w', newline='') as handle:
        w = csv.DictWriter(handle, fieldnames=['row_id', 'run', 'time_kst', 'method', 'uri', 'decoded', 'patterns'])
        w.writeheader()
        w.writerows(hits)
    report['written'] = ['real_normal_n1.csv', 'extract_runs.csv', 'forbidden_hits.csv', 'extract_report.json']
    report['rows_written'] = len(rows_out)
    report['n1_rows'] = len(n1)
    report['gate'] = dict(forbidden_rows=len(hits), test_overlap_rows=gate_total, ok=not hits and not gate_total)
    report['seconds'] = round(time.time() - started, 1)
    json.dump(report, open(f'{OUT}/extract_report.json', 'w'), ensure_ascii=False, indent=1)
    print(json.dumps(dict(table=flat, forbidden=report['forbidden']['by_pattern'], forbidden_rows=len(hits),
                          gate_overlap={n: {k: overlap[n][k]['n1_rows'] for k in ('digits_keep', 'digits_replace')} for n in gate_sets},
                          ref_overlap={n: {k: overlap[n][k]['n1_rows'] for k in ('digits_keep', 'digits_replace')} for n in ref_sets}),
                     ensure_ascii=False, indent=1), file=sys.stderr)
    return 0 if report['gate']['ok'] else 5


if __name__ == '__main__':
    sys.exit(main())
