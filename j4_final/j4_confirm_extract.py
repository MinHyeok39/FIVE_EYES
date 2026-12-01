#!/usr/bin/env python3
"""J4 확인용 수집 추출 전용 스크립트(2026-11-24, 수집 전 고정). 위험도는 계산하지 않는다.

같은 방식: 11/23 실제 정상 추출(scripts/j4_extract.py, reports/j4/MANIFEST.sha256로 고정)과 같다.
  검색문   : reports/j4/확인수집_추출_export.spl, _count.spl = j4_extract.Q_EXPORT, Q_COUNT(시작할 때 문자 단위로 같음을 확인)
             index=fiveeyes_web sourcetype=access_combined clientip=10.10.10.102, rex는 spl/03_web_raw.spl
  N1 판별  : UA가 ' FIVE-EYES-NORMAL-N1/1'로 끝남(j4_extract.ua_class), 출발지 10.10.10.102, OPTIONS * 제외
  요청줄   : _raw를 j2_common.REX로 다시 풀어 SPL rex·Splunk 필드와 비교(j4_extract와 같은 field_diff)
  금지 입력: j4_extract.forbidden(21개 패턴: F01·F02 + 정규식 19개), 공인 IPv4 검사(j4_extract.public_ipv4)
  시험 세트: j4_extract와 같은 방식(data/j2/dataset.csv, T_hardneg는 hardneg_review 판정). gate = T_artex·T_hardneg·T_hardneg_hold
조회: scripts/splunk_run.py를 그대로 하위 프로세스로 부른다(whoami 1회 + 구간마다 내보내기 1 + 건수 1 + IDS 1).
  결과는 표준 출력(JSON)으로만 받아 메모리에서 쓴다. _raw·UA 원문·출발지 IP는 파일에도 화면에도 남기지 않는다(UA는 분류 수만).
  splunk_run.py가 0이 아닌 값으로 끝나면(오류·경고·기간 거부) 바로 멈춘다. 재시도는 하지 않는다.
멈춤(데이터 파일을 쓰지 않음): 내보낸 행 수 != 건수 검색 합계, N1 수·N1 상태 분포가 두 검색에서 다름, 계정이 soc_api/soc_reader가 아님.

  run   --windows W.json --out-dir D : 구간 파일 W = {"runs": [{"run": "c1", "start": "2026-11-25 10:00:00", "end": "2026-11-25 10:15:00"}]}
          시각은 KST, start 포함·end 제외. run은 영문·숫자·_- 1~16자. 구간은 서로 겹치지 않고, end는 지금보다 120초 이상 앞이어야 한다.
          자기 검사 파일 reports/j4/확인수집_추출스크립트.sha256이 있고 맞아야 실행한다.
  repro --out-dir D                  : 11/23 3·4차 구간(data/j4/extract_report.json의 earliest·latest)으로 같은 처리를 하고
          data/j4/real_normal_n1.csv의 3·4차 행과 대조한다. 기대: N1 1,061·949행, (epoch, 메서드, URI) 다중집합 같음, IDS 0,
          금지 입력 0, gate 겹침 0, 참고 세트 겹침이 11/23 by_run 값과 같음.
출력(D 안, 이미 있으면 거부, 0400): confirm_normal_n1.csv(j4_confirm_score.py 입력 형식 = real_normal_n1.csv와 같은 열),
  confirm_forbidden_hits.csv, confirm_extract_report.json. 멈추면 confirm_extract_report.failed.json만 쓴다.
Exit: 0 통과 | 2 멈춤 | 3 repro 불일치 | 4 디스크 | 5 썼지만 검토 필요(N1 아닌 행·금지 입력·gate 겹침) | 6 공인 IPv4(쓰지 않음) | 7 출력 파일이 이미 있음
Run: nice -n 19 /usr/bin/python3 -I -B reports/j4/j4_confirm_extract.py {run|repro} ...   (venv에는 requests가 없다)
"""
import argparse, collections, csv, datetime as dt, hashlib, json, os, re, shutil, subprocess, sys, time

FEML = os.path.expanduser('~/fe-ml')
os.chdir(FEML)
os.umask(0o077)
HERE = 'reports/j4'
SELF_SHA = f'{HERE}/확인수집_추출스크립트.sha256'
SPL = {k: f'{HERE}/확인수집_추출_{k}.spl' for k in ('export', 'count', 'ids')}
RUNNER = 'scripts/splunk_run.py'
PY = '/usr/bin/python3'
# locked inputs: path -> manifest that holds its sha256
LOCKED = {
    'scripts/splunk_run.py': 'reports/LOCK_v1.sha256',
    'spl/03_web_raw.spl': 'reports/LOCK_v1.sha256',
    'spl/04_ids_raw.spl': 'reports/LOCK_v1.sha256',
    'scripts/j4_extract.py': 'reports/j4/MANIFEST.sha256',
    'scripts/j2_common.py': 'reports/j4/MANIFEST_features.sha256',
    'data/j4/extract_report.json': 'data/j4/MANIFEST.sha256',
    'data/j4/real_normal_n1.csv': 'data/j4/MANIFEST.sha256',
    'data/j2/dataset.csv': 'data/j2/MANIFEST.sha256',
    'data/j1/hardneg_review.csv': 'data/j1/MANIFEST_final.sha256',
}
OUT_FILES = ('confirm_normal_n1.csv', 'confirm_forbidden_hits.csv', 'confirm_extract_report.json', 'confirm_extract_report.failed.json')
RUN_ID = re.compile(r'^[A-Za-z0-9_-]{1,16}$')
SETTLE = 120
MIN_FREE_MB = 2000
GATE = ['T_artex', 'T_hardneg', 'T_hardneg_hold']
REF = ['T_artex_ref', 'T_browser', 'T_browser_ref', 'B_syn', 'A_pub']
REPRO_RUNS = {3: 1061, 4: 949}


class Stop(Exception):
    pass


def sha(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def manifest_entry(manifest, path):
    for line in open(manifest, encoding='utf-8'):
        h, name = line.rstrip('\n').split(None, 1)
        if name.lstrip('*') == path:
            return h
    raise Stop(f'{path} not in {manifest}')


def start_checks(mode):
    checks = {}
    for path, manifest in LOCKED.items():
        if sha(path) != manifest_entry(manifest, path):
            raise Stop(f'sha256 mismatch: {path} ({manifest})')
        checks[path] = sha(path)
    if os.path.exists(SELF_SHA):
        for line in open(SELF_SHA, encoding='utf-8'):
            h, name = line.rstrip('\n').split(None, 1)
            if sha(name.lstrip('*')) != h:
                raise Stop(f'self check failed: {name}')
        checks['self'] = f'{SELF_SHA} ok'
    elif mode == 'run':
        raise Stop(f'{SELF_SHA} is missing: the script is not locked yet (only repro may run)')
    else:
        checks['self'] = 'not locked yet (repro before locking)'
    return checks


sys.path.insert(0, os.path.join(FEML, 'scripts'))


def load_x():
    """scripts/j4_extract.py functions, imported only after its sha256 is checked (importing runs no search, writes nothing)."""
    import j4_extract as X
    os.chdir(FEML)
    os.umask(0o077)
    strip = lambda text: '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#')).strip()
    if strip(open(SPL['export']).read()) != X.Q_EXPORT or strip(open(SPL['count']).read()) != X.Q_COUNT:
        raise Stop('SPL files differ from j4_extract Q_EXPORT / Q_COUNT')
    rep = json.load(open('data/j4/extract_report.json'))
    if rep['spl_export'] != X.Q_EXPORT or rep['spl_count'] != X.Q_COUNT:
        raise Stop('j4_extract queries differ from the 11/23 extract_report.json')
    return X


def splunk(args, label, log):
    """One call of scripts/splunk_run.py. Rows come back on stdout only (no --out file)."""
    t0 = time.time()
    r = subprocess.run([PY, '-I', '-B', RUNNER] + args, capture_output=True, text=True, cwd=FEML)
    tail = [l for l in r.stderr.splitlines() if l.strip()][-3:]
    log.append(dict(label=label, args=[a for a in args if not a.endswith('.spl')], rc=r.returncode, seconds=round(time.time() - t0, 2),
                    runner_stderr=[l[:300] for l in tail]))
    if r.returncode != 0:
        raise Stop(f'{label}: splunk_run.py rc={r.returncode} {tail}')
    return json.loads(r.stdout)


def whoami(log):
    who = splunk(['whoami'], 'whoami', log)
    who = dict(username=who.get('username'), roles=who.get('roles'))
    if who['username'] != 'soc_api' or list(who['roles'] or []) != ['soc_reader']:
        raise Stop('account is not soc_api with only soc_reader')
    return who


def extract_window(X, w, log):
    label, e, l = w['run'], w['earliest'], w['latest']
    exported = splunk(['search', SPL['export'], '--earliest', str(e), '--latest', str(l)], f'{label} export', log)
    counted = splunk(['search', SPL['count'], '--earliest', str(e), '--latest', str(l)], f'{label} count', log)
    ids = splunk(['search', SPL['ids'], '--earliest', str(e), '--latest', str(l)], f'{label} ids', log)
    count_total = sum(int(r['count']) for r in counted)
    count_n1 = sum(int(r['count']) for r in counted if r.get('n1') == 'N1')
    count_n1_status = dict(sorted((r['c_status'], int(r['count'])) for r in counted if r.get('n1') == 'N1'))
    parsed, diff = [], collections.Counter()
    ua_classes = collections.Counter()
    ua_distinct = len({r.get('c_ua') or '(rex fail)' for r in exported})
    for r in exported:
        raw = r.get('_raw', '')
        m, p = X.REX.search(raw), X.PROTO.search(raw)
        if not m:
            parsed.append(dict(epoch=r['epoch'], parse='fail'))
            diff['local_rex_fail'] += 1
            continue
        g = m.groupdict()
        for local in ('c_ip', 'c_method', 'c_uri', 'c_status', 'c_ua'):
            if g[local] != r.get(local):
                diff[f'{local}: local REX != SPL rex'] += 1
        for local, auto in (('c_ip', 'clientip'), ('c_method', 'method'), ('c_uri', 'uri'), ('c_status', 'status'), ('c_ua', 'useragent')):
            if g[local] != r.get(auto):
                diff[f'{local}: local REX != Splunk field {auto}'] += 1
        cls = X.ua_class(g['c_ua'])
        ua_classes[cls] += 1
        reason = ''
        if g['c_method'].upper() == 'OPTIONS' and g['c_uri'] == '*':
            reason = 'options_star'
        elif cls != 'N1':
            reason = f'ua_{cls}'
        elif g['c_ip'] != X.CLIENT:
            reason = 'client_mismatch'
        parsed.append(dict(epoch=r['epoch'], parse='ok', method=g['c_method'], uri=g['c_uri'], protocol=p.group('proto') if p else '',
                           status=g['c_status'], bytes=g['c_bytes'], ua_class=cls, excluded_reason=reason))
    del exported  # _raw, UA text and client IP leave memory here
    n1 = [x for x in parsed if x['parse'] == 'ok' and x['excluded_reason'] == '']
    n1_status = dict(sorted(collections.Counter(x['status'] for x in n1).items()))
    checks = dict(export_eq_count=len(parsed) == count_total, export_n1_eq_count_n1=len(n1) == count_n1,
                  n1_status_eq=n1_status == count_n1_status)
    ids_total = sum(int(r['count']) for r in ids)
    rec = dict(run=label, start_kst=w['start'], end_kst_exclusive=w['end'], earliest=e, latest=l, exported=len(parsed), counted=count_total,
               export_n1=len(n1), count_n1=count_n1, non_n1=len(parsed) - len(n1), export_n1_status=n1_status, count_n1_status=count_n1_status,
               excluded=dict(collections.Counter(x.get('excluded_reason') or 'parse_fail' for x in parsed if x['parse'] != 'ok' or x['excluded_reason'])),
               ua_classes=dict(ua_classes), ua_distinct=ua_distinct, field_diff=dict(diff), checks=checks,
               ids_alerts_10_10_10_102=ids_total, ids_breakdown=ids)
    for x in parsed:
        x['run'] = label
    print(f"{label} exported={len(parsed)} counted={count_total} n1(export/count)={len(n1)}/{count_n1} status={n1_status} "
          f"non_n1={len(parsed) - len(n1)} ids={ids_total} checks_ok={all(checks.values())}", file=sys.stderr)
    return rec, parsed


def kst(epoch, fmt='%Y-%m-%d %H:%M:%S'):
    return dt.datetime.fromtimestamp(float(epoch), dt.timezone(dt.timedelta(hours=9))).strftime(fmt)


def overlap_sets(X, n1):
    ds = list(csv.DictReader(open('data/j2/dataset.csv')))
    review = list(csv.DictReader(open('data/j1/hardneg_review.csv', encoding='utf-8-sig')))
    verdict = {r['형태 ID']: r['판정(정상/정상 아님/보류)'] for r in review}
    sets = collections.defaultdict(list)
    for r in ds:
        name = r['set']
        if name == 'T_hardneg_cand':
            name = {'정상': 'T_hardneg', '보류': 'T_hardneg_hold'}.get(verdict.get(r['group']), 'T_hardneg_other')
        sets[name].append(r)
    out = {}
    for name in GATE + REF:
        per = dict(set_rows=len(sets[name]))
        for digits in (False, True):
            keys = {X.line_key(r['method'], r['uri'], digits) for r in sets[name]}
            hit = [x for x in n1 if X.line_key(x['method'], x['uri'], digits) in keys]
            per['digits_replace' if digits else 'digits_keep'] = dict(
                n1_rows=len(hit), n1_unique_lines=len({X.line_key(x['method'], x['uri'], digits) for x in hit}),
                by_run=dict(collections.Counter(str(x['run']) for x in hit)))
        out[name] = per
    return out


def write_new(path, writer):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', newline='', encoding='utf-8') as handle:
        writer(handle)
    os.chmod(path, 0o400)


def extract(X, windows, out_dir, mode):
    report = dict(mode=mode, started_kst=kst(time.time()), client=X.CLIENT, n1_user_agent=X.N1_UA, risk_computed=False,
                  spl={k: dict(path=p, sha256=sha(p)) for k, p in SPL.items()}, runner=dict(path=RUNNER, sha256=sha(RUNNER)),
                  earliest_inclusive=True, latest_exclusive=True, windows=windows, runs=[], searches=[])
    report['start_checks'] = start_checks(mode)
    free = shutil.disk_usage('/').free // 2**20
    report['root_free_mb'] = free
    if free < MIN_FREE_MB:
        print(f'STOP: root free {free} MB', file=sys.stderr)
        return 4, report, None
    rows = []
    try:
        report['whoami'] = whoami(report['searches'])
        for w in windows:
            rec, parsed = extract_window(X, w, report['searches'])
            report['runs'].append(rec)
            if not all(rec['checks'].values()):
                raise Stop(f"run {w['run']} checks failed {[k for k, v in rec['checks'].items() if not v]}")
            rows += parsed
    except Stop as error:
        report['status'] = f'stop: {error}'
        report['finished_kst'] = kst(time.time())
        write_new(os.path.join(out_dir, 'confirm_extract_report.failed.json'), lambda h: json.dump(report, h, ensure_ascii=False, indent=1))
        print(f"status={report['status']} (only confirm_extract_report.failed.json written)", file=sys.stderr)
        return 2, report, None
    pub = sum(bool(X.public_ipv4(x['uri'])) for x in rows if x['parse'] == 'ok')
    report['public_ipv4_rows'] = pub
    if pub:
        report['status'] = 'stop: public IPv4 address in request lines (rows not written)'
        write_new(os.path.join(out_dir, 'confirm_extract_report.failed.json'), lambda h: json.dump(report, h, ensure_ascii=False, indent=1))
        return 6, report, None
    for i, x in enumerate(sorted(rows, key=lambda x: (float(x['epoch']), str(x['run']))), 1):
        x['row_id'] = i
    rows.sort(key=lambda x: x['row_id'])
    n1 = [x for x in rows if x['parse'] == 'ok' and x['excluded_reason'] == '']
    hits = []
    for x in n1:
        h = X.forbidden(x['method'], x['uri'])
        if h:
            hits.append(dict(row_id=x['row_id'], run=x['run'], time_kst=kst(x['epoch']), method=x['method'], uri=x['uri'],
                             decoded=X.normalize(x['uri']), patterns=' | '.join(h)))
    report['forbidden'] = dict(patterns=len(X.FORBIDDEN_NAMES), rows_hit=len(hits),
                               by_pattern={n: sum(n in h['patterns'] for h in hits) for n in X.FORBIDDEN_NAMES})
    ov = overlap_sets(X, n1)
    report['test_overlap'] = dict(gate=GATE, reference=REF, sets=ov)
    gate_rows = sum(ov[n][k]['n1_rows'] for n in GATE for k in ('digits_keep', 'digits_replace'))
    non_n1 = len(rows) - len(n1)
    report['gate'] = dict(non_n1_rows=non_n1, forbidden_rows=len(hits), test_overlap_rows=gate_rows, ok=not (non_n1 or hits or gate_rows))
    report['rows_written'], report['n1_rows'] = len(rows), len(n1)
    report['ids_alerts_10_10_10_102_total'] = sum(r['ids_alerts_10_10_10_102'] for r in report['runs'])
    cols = ['row_id', 'run', 'date_kst', 'time_kst', 'epoch', 'method', 'uri', 'protocol', 'status', 'bytes', 'ua_class', 'excluded_reason']

    def rows_writer(handle):
        w = csv.DictWriter(handle, fieldnames=cols)
        w.writeheader()
        for x in rows:
            base = dict(row_id=x['row_id'], run=x['run'], date_kst=kst(x['epoch'], '%Y-%m-%d'), time_kst=kst(x['epoch'], '%H:%M:%S'), epoch=x['epoch'])
            if x['parse'] != 'ok':
                w.writerow(dict(base, excluded_reason='parse_fail'))
            else:
                w.writerow(dict(base, method=x['method'], uri=x['uri'], protocol=x['protocol'], status=x['status'], bytes=x['bytes'],
                                ua_class=x['ua_class'], excluded_reason=x['excluded_reason']))

    def hits_writer(handle):
        w = csv.DictWriter(handle, fieldnames=['row_id', 'run', 'time_kst', 'method', 'uri', 'decoded', 'patterns'])
        w.writeheader()
        w.writerows(hits)

    write_new(os.path.join(out_dir, 'confirm_normal_n1.csv'), rows_writer)
    write_new(os.path.join(out_dir, 'confirm_forbidden_hits.csv'), hits_writer)
    report['outputs'] = {f: sha(os.path.join(out_dir, f)) for f in ('confirm_normal_n1.csv', 'confirm_forbidden_hits.csv')}
    report['status'] = 'ok' if report['gate']['ok'] else 'written, review needed (non-N1 rows, forbidden input or test-set overlap)'
    report['finished_kst'] = kst(time.time())
    return (0 if report['gate']['ok'] else 5), report, rows


def parse_windows(path, now):
    spec = json.load(open(path, encoding='utf-8'))
    out, seen = [], set()
    for w in spec['runs']:
        run = str(w['run'])
        if not RUN_ID.fullmatch(run) or run in seen:
            raise Stop(f'bad or repeated run id {run!r}')
        seen.add(run)
        e = int(dt.datetime.strptime(w['start'], '%Y-%m-%d %H:%M:%S').replace(tzinfo=dt.timezone(dt.timedelta(hours=9))).timestamp())
        l = int(dt.datetime.strptime(w['end'], '%Y-%m-%d %H:%M:%S').replace(tzinfo=dt.timezone(dt.timedelta(hours=9))).timestamp())
        if not e < l:
            raise Stop(f'run {run}: start must be before end')
        if l > now - SETTLE:
            raise Stop(f'run {run}: end must be at least {SETTLE} s before now (index delay)')
        out.append(dict(run=run, start=w['start'], end=w['end'], earliest=e, latest=l))
    out.sort(key=lambda w: w['earliest'])
    for a, b in zip(out, out[1:]):
        if b['earliest'] < a['latest']:
            raise Stop(f"runs {a['run']} and {b['run']} overlap")
    return out


def repro_compare(rows, report):
    ref = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['run'] in ('3', '4') and r['excluded_reason'] == '']
    got = [x for x in rows if x['parse'] == 'ok' and x['excluded_reason'] == '']
    res = {}
    for run, expected in REPRO_RUNS.items():
        a = collections.Counter((int(float(r['epoch'])), r['method'], r['uri']) for r in ref if r['run'] == str(run))
        b = collections.Counter((int(float(x['epoch'])), x['method'], x['uri']) for x in got if str(x['run']) == str(run))
        a5 = collections.Counter((int(float(r['epoch'])), r['method'], r['uri'], r['protocol'], r['status'], r['bytes']) for r in ref if r['run'] == str(run))
        b5 = collections.Counter((int(float(x['epoch'])), x['method'], x['uri'], x['protocol'], x['status'], x['bytes']) for x in got if str(x['run']) == str(run))
        rec = next(r for r in report['runs'] if str(r['run']) == str(run))
        res[f'run{run}'] = dict(rows=sum(b.values()), expected_rows=expected, rows_ok=sum(b.values()) == expected == sum(a.values()),
                                time_method_uri_equal=a == b, only_in_1123=sum((a - b).values()), only_in_new=sum((b - a).values()),
                                with_protocol_status_bytes_equal=a5 == b5, ids_alerts=rec['ids_alerts_10_10_10_102'], ids_zero=rec['ids_alerts_10_10_10_102'] == 0)
    old = json.load(open('data/j4/extract_report.json'))['test_overlap']['sets']
    ref_ok = {}
    for name in GATE + REF:
        for k in ('digits_keep', 'digits_replace'):
            want = {r: n for r, n in old[name][k]['by_run'].items() if r in ('3', '4')}
            ref_ok[f'{name}/{k}'] = report['test_overlap']['sets'][name][k]['by_run'] == want
    res['test_overlap_by_run_equal_1123'] = f'{sum(ref_ok.values())}/{len(ref_ok)}'
    res['forbidden_zero'] = report['forbidden']['rows_hit'] == 0
    res['gate_ok'] = report['gate']['ok']
    res['ok'] = (all(v['rows_ok'] and v['time_method_uri_equal'] and v['ids_zero'] for k, v in res.items() if k.startswith('run'))
                 and all(ref_ok.values()) and res['forbidden_zero'] and res['gate_ok'])
    return res


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='mode', required=True)
    p = sub.add_parser('run')
    p.add_argument('--windows', required=True)
    p.add_argument('--out-dir', required=True)
    q = sub.add_parser('repro')
    q.add_argument('--out-dir', required=True)
    args = ap.parse_args()
    if not os.path.isdir(args.out_dir):
        print(f'STOP: no directory {args.out_dir}', file=sys.stderr)
        return 2
    existing = [f for f in OUT_FILES if os.path.exists(os.path.join(args.out_dir, f))]
    if existing:
        print(f'refused: output exists {existing}', file=sys.stderr)
        return 7
    try:
        start_checks(args.mode)
        X = load_x()
        if args.mode == 'run':
            windows = parse_windows(args.windows, time.time())
        else:
            old = json.load(open('data/j4/extract_report.json'))['runs']
            windows = [dict(run=str(r['run']), start=r['start_kst'], end=r['end_kst_exclusive'], earliest=r['earliest'], latest=r['latest'])
                       for r in old if r['run'] in REPRO_RUNS]
    except Stop as error:
        print(f'STOP: {error}', file=sys.stderr)
        return 2
    code, report, rows = extract(X, windows, args.out_dir, args.mode)
    if rows is not None:
        if args.mode == 'repro':
            report['repro'] = repro_compare(rows, report)
            if not report['repro']['ok']:
                code = 3
        write_new(os.path.join(args.out_dir, 'confirm_extract_report.json'), lambda h: json.dump(report, h, ensure_ascii=False, indent=1))
    summary = {k: report.get(k) for k in ('status', 'rows_written', 'n1_rows', 'gate', 'ids_alerts_10_10_10_102_total', 'repro')}
    summary['runs'] = [{k: r[k] for k in ('run', 'exported', 'counted', 'export_n1', 'non_n1', 'export_n1_status', 'ids_alerts_10_10_10_102', 'field_diff', 'checks')}
                       for r in report['runs']]
    summary['searches'] = [(s['label'], s['rc'], s['seconds']) for s in report['searches']]
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return code


if __name__ == '__main__':
    sys.exit(main())
