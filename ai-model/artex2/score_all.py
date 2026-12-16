#!/usr/bin/env python3
"""Artex 2차 공격 요청 전체(서버 도달 + IPS 차단)를 운영 채점기와 같은 코드·모델로 따로 채점해 AI 단독 탐지율을 낸다.
기준: 같은 폴더 00_criteria.md(0400). 화면과 출력에는 집계, 줄 해시 앞 8자, 줄별 38 이상 여부만 낸다.
요청줄 원문과 점수 숫자는 쓰지 않는다.
  /opt/fiveeyes-ml/venv/bin/python -I -B score_all.py --selftest   # 가짜 요청줄만, 실데이터 안 읽음, 파일 안 씀
  /opt/fiveeyes-ml/venv/bin/python -I -B score_all.py --run        # 실데이터 채점, 출력 2개(이미 있으면 멈춤)
"""
import csv
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import resource
import socket
import sys
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

W = os.path.dirname(os.path.abspath(__file__))
COPY = os.path.join(W, 'copy')
PAIR = '/home/five/fe-ml/tmp/ml1_observe/artex_pair_20261127/'
A2 = '/home/five/fe-ml/tmp/ml1_observe/artex2_20261127/'
HOST = 'five-VMware-Virtual-Platform'
ARTEX = '10.10.10.101'
R2 = (1795746300, 1795752900)
THRESHOLD = 38
MEM_MIN_MB = 600
SHA = {
    PAIR + 'eve_artex_20261126_27.json': '1f87f2254157e18f5ca423fd05c4b6120b6d113fbd7db204bf941e151e8dabc2',
    PAIR + 'P1.csv': '185493e56cc9d5e9cecc083f1d28bad8f580c1c68cd58d7ac93f7272d6d4d8a3',
    PAIR + 'P2.csv': '28fd48c84bae88801ddb96969c8dcb0f24563ef27d98def384120200b4efc25d',
    PAIR + 'keymap.json': '9080ac63258a6dd32fc43a26380b0ae20494c7a5af27ea32ed7b3cf9ce9a27ce',
    A2 + 'gen_spl.py': '82b6bbaf20f23362a954435f47815e5e8ce631659b0b225c728c9b914a878232',
    A2 + 'rules_web.tsv': 'e5d36cfd2dfaa29d817b96f765832ba0251255ab3d265ef591cbc514b84be921',
    A2 + 'params.json': 'd06c240785a6ae1dca36c9331c67dfaeef56190b3843adc2377c6327adaf1490',
}
MODEL_SHA = 'db7c89100ff29bb2cee9545553ef0f9cfd531d7fdafc8b112f774c17ace7bc20'
BUNDLE_ID = '692cce69b07e33b6972e5907d8204d322d2d6216a38f018339a46b94f6727f95'
EXPECT = {'경보 없음': (9, 3), '경보만': (44, 36), 'lines': (16, 11)}
UNSURE = ('dbb4018c', 'e6d475d2')
SURS = ('차단', '경보만', '경보 없음')
OUT_SCOPE = ('SQL 삽입', '민감 파일')
OUT_JSON = os.path.join(W, 'out_ai_only.json')
OUT_LINES = os.path.join(W, 'lines_flags.csv')
ESC = {'"': '\\"', '\\': '\\\\', '\b': '\\b', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\v': '\\v'}
FAKE_PREFIX = '0.0.0.0 - - [27/Nov/2026:12:00:00 +0900] "'
FAKE_SUFFIX = '" 000 - "-" "-"'


def die(code, msg):
    print('멈춤:', msg)
    sys.exit(code)


def sha256f(path):
    h = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def apache_escape(s):
    out = []
    for b in s.encode('utf-8'):
        c = chr(b)
        if c in ESC:
            out.append(ESC[c])
        elif b < 0x20 or b >= 0x7f:
            out.append('\\x%02x' % b)
        else:
            out.append(c)
    return ''.join(out)


def line_key(method, uri):
    return hashlib.sha256((method + ' ' + uri).encode('utf-8')).hexdigest()


def k_of(method, url):
    return line_key(method, apache_escape(url))


def epoch(ts):
    return datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%f%z').timestamp()


def in_r2(t):
    return R2[0] <= t <= R2[1]


def mem_available_mb():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return 0


def pct(a, b):
    return '해당 없음' if b == 0 else f'{100 * a / b:.1f}%'


# ------------------------------------------------------------------------------------------------ 운영 코드·분류기 불러오기
def load_prod():
    if sha256f(os.path.join(COPY, 'MANIFEST.sha256')) != BUNDLE_ID:
        die(3, '사본 MANIFEST가 bundle_id와 다름')
    if sha256f(os.path.join(COPY, 'model', 'm3_final.joblib')) != MODEL_SHA:
        die(3, '사본 모델 sha 다름')
    sys.path.insert(0, COPY)
    import scorer
    if os.path.realpath(os.path.dirname(scorer.__file__)) != os.path.realpath(os.path.join(COPY, 'scorer')):
        die(6, 'scorer 패키지가 사본이 아님')
    from scorer import config as C, integrity, record
    from scorer.score import Scorer
    cfg = C.from_env({'FEML_BASE': COPY})
    try:
        integ = integrity.check(cfg)
        j2, _ = integrity.import_libs(cfg)
        feats = integrity.check_features(j2, cfg.build_report_path)
    except integrity.IntegrityError as error:
        die(6, f'운영 시작 검사 실패: {error}')
    if C.THRESHOLD != THRESHOLD or integ['hashes']['model'] != MODEL_SHA:
        die(6, '기준점 또는 모델 sha 다름')
    return {'record': record, 'j2': j2, 'scorer': Scorer(cfg.model_path, j2, feats), 'versions': integ['versions'],
            'code_sha256': integ['code_sha256']}


def load_classifier():
    saved = sys.argv
    sys.argv = ['gen_spl.py', A2]
    try:
        spec = importlib.util.spec_from_file_location('gen_spl_fixed', A2 + 'gen_spl.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.argv = saved
    return mod


def classify_plus(mod, method, uri):
    """참고용: '+'를 공백으로 푸는 디코딩이면 어떤 유형이 되는지(판정에 쓰지 않음)."""
    u, m = unquote_plus(unquote_plus(uri)).lower(), method.lower()
    for _, typ, field, rx in mod.rules():
        if re.search(rx, m if field == 'method' else u):
            return typ
    return '공격 아님'


def restore(prod, method, url, proto):
    """eve 메서드·URL → 운영과 같은 파싱으로 (method, uri). 파싱 실패면 None."""
    raw = FAKE_PREFIX + apache_escape(method + ' ' + url + ' ' + (proto or 'HTTP/1.1')) + FAKE_SUFFIX
    p = prod['record'].parse(prod['j2'].REX, raw)
    return None if p is None else (p['method'], p['uri'])


# ------------------------------------------------------------------------------------------------ 집계
def stat(reqs):
    keys = {r['k'] for r in reqs}
    kg = {r['k'] for r in reqs if r['ai']}
    n, g = len(reqs), sum(1 for r in reqs if r['ai'])
    return {'lines': len(keys), 'ge38_lines': len(kg), 'rate_lines': pct(len(kg), len(keys)),
            'req': n, 'ge38_req': g, 'rate_req': pct(g, n)}


def four(reqs):
    cell = lambda s, a: ('둘 다 잡음' if s and a else 'Suricata만 잡음' if s else 'AI만 잡음' if a else '둘 다 놓침')
    req = Counter(cell(r['sur'] != '경보 없음', r['ai']) for r in reqs)
    by = defaultdict(list)
    for r in reqs:
        by[r['k']].append(r)
    lines, mixed = Counter(), 0
    for rs in by.values():
        caught = {r['sur'] != '경보 없음' for r in rs}
        mixed += len(caught) > 1
        lines[cell(True in caught, rs[0]['ai'])] += 1
    names = ('Suricata만 잡음', 'AI만 잡음', '둘 다 잡음', '둘 다 놓침')
    return {'건수': {n: req[n] for n in names}, '줄': {n: lines[n] for n in names}, 'Suricata 판정 섞인 줄': mixed}


def tables(allreq, attack_types):
    t1 = {s: stat([r for r in allreq if r['sur'] == s]) for s in SURS}
    groups = defaultdict(set)
    for r in allreq:
        groups[r['k']].add(r['sur'])
    t1['결과 둘 이상에 걸친 줄'] = sum(1 for v in groups.values() if len(v) > 1)
    t2 = {t: stat([r for r in allreq if r['typ'] == t]) for t in attack_types if any(r['typ'] == t for r in allreq)}
    t2_absent = [t for t in attack_types if t not in t2]
    t2d = {t: {s: stat([r for r in allreq if r['typ'] == t and r['sur'] == s]) for s in SURS} for t in t2}
    return t1, t2, t2_absent, t2d, stat(allreq), four(allreq)


# ------------------------------------------------------------------------------------------------ 자체 시험(가짜만)
def selftest():
    if socket.gethostname() != HOST:
        die(2, 'hostname 다름')
    mem = mem_available_mb()
    if mem < MEM_MIN_MB:
        die(7, f'MemAvailable {mem}MB < {MEM_MIN_MB}MB')
    for p, want in SHA.items():
        if p.endswith(('gen_spl.py', 'rules_web.tsv', 'params.json')) and sha256f(p) != want:
            die(3, '분류기·규칙 sha 다름')
    prod = load_prod()
    gs = load_classifier()
    ok = Counter()
    # 1) 복원: 보통 URL은 그대로, 특수 바이트는 Apache식 이스케이프로
    for x in gs.T0:
        m, u = x.split(' ', 1)
        got = restore(prod, m, u, 'HTTP/1.1')
        ok['복원 그대로' if got == (m, apache_escape(u)) else '복원 다름'] += 1
    odd = '/x?a="b"&c=\\d&e=\x01&f=\u00e9'
    got = restore(prod, 'GET', odd, None)
    ok['특수 바이트 복원 = 이스케이프' if got == ('GET', apache_escape(odd)) else '특수 바이트 복원 다름'] += 1
    ok['공백 URL 파싱 결과가 eve와 다름' if restore(prod, 'GET', '/a b', None) != ('GET', '/a b') else '공백 URL 같음'] += 1
    # 2) 분류기: gen_spl --classify와 같은 함수
    types = Counter(gs.classify(*x.split(' ', 1)) for x in gs.T0)
    # 3) 채점: 가짜 줄 점수가 0~100 정수, 같은 줄은 같은 점수
    pairs = [tuple(x.split(' ', 1)) for x in gs.T0]
    risks = prod['scorer'].risks(pairs + pairs[:3])
    ok['점수 형식 정상' if all(isinstance(v, int) and 0 <= v <= 100 for v in risks) and risks[-3:] == risks[:3] else '점수 형식 이상'] += 1
    ge = sum(v >= THRESHOLD for v in risks[:len(pairs)])
    # 4) 집계: 손으로 정한 기대값
    R = lambda k, s, a, t='SSRF': {'k': k, 'sur': s, 'ai': a, 'typ': t}
    syn = [R('a', '차단', True), R('a', '차단', True), R('b', '차단', False), R('c', '경보만', True), R('d', '경보 없음', False),
           R('d', '경보 없음', False), R('e', '경보 없음', True, '민감 파일'), R('b', '경보 없음', False)]
    t1, t2, absent, _, tot, fr = tables(syn, ['SSRF', '민감 파일', 'XSS'])
    exp_ok = (t1['차단'] == {'lines': 2, 'ge38_lines': 1, 'rate_lines': '50.0%', 'req': 3, 'ge38_req': 2, 'rate_req': '66.7%'}
              and t1['결과 둘 이상에 걸친 줄'] == 1 and t1['경보 없음']['lines'] == 3 and absent == ['XSS']
              and tot['lines'] == 5 and tot['ge38_lines'] == 3 and tot['req'] == 8 and tot['ge38_req'] == 4
              and fr['건수'] == {'Suricata만 잡음': 1, 'AI만 잡음': 1, '둘 다 잡음': 3, '둘 다 놓침': 3}
              and fr['줄'] == {'Suricata만 잡음': 1, 'AI만 잡음': 1, '둘 다 잡음': 2, '둘 다 놓침': 1}
              and fr['Suricata 판정 섞인 줄'] == 1 and t2['민감 파일']['ge38_req'] == 1 and pct(1, 0) == '해당 없음')
    ok['집계 기대값 같음' if exp_ok else '집계 기대값 다름'] += 1
    print('자체 시험(가짜 줄', len(gs.T0), '개):', dict(ok))
    print('가짜 줄 분류:', dict(types), '/ 가짜 줄 38 이상', ge)
    print('버전', prod['versions'], 'MemAvailable', mem, 'MB, 최대 RSS',
          round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1), 'MB')
    bad = [k for k in ok if '다름' in k and k != '공백 URL 파싱 결과가 eve와 다름' or '이상' in k]
    sys.exit(1 if bad else 0)


# ------------------------------------------------------------------------------------------------ 실데이터
def run():
    if socket.gethostname() != HOST:
        die(2, 'hostname 다름')
    for p in (OUT_JSON, OUT_LINES):
        if os.path.exists(p):
            die(8, '출력 파일이 이미 있음')
    for p, want in SHA.items():
        if sha256f(p) != want:
            die(3, '입력 sha 다름: ' + os.path.basename(p))
    mem0 = mem_available_mb()
    if mem0 < MEM_MIN_MB:
        die(7, f'MemAvailable {mem0}MB < {MEM_MIN_MB}MB')
    params = json.load(open(A2 + 'params.json', encoding='utf-8'))
    ATTACK = params['attack_types']
    if tuple(params['r2']['search']) != R2:
        die(3, 'params r2 구간 다름')
    prod = load_prod()
    gs = load_classifier()
    ref = Counter()

    # eve 읽기
    http = []
    tx = defaultdict(lambda: {'t': [], 'act': Counter(), 'drop': 0, 'mu': Counter(), 'proto': Counter()})
    drops_flow = set()
    for line in open(PAIR + 'eve_artex_20261126_27.json', encoding='utf-8'):
        j = json.loads(line)
        et = j.get('event_type')
        if et not in ('http', 'alert', 'drop') or ARTEX not in (j.get('src_ip'), j.get('dest_ip')):
            continue
        t = epoch(j['timestamp'])
        f, x = j.get('flow_id'), j.get('tx_id')
        h = j.get('http') if isinstance(j.get('http'), dict) else {}
        if et == 'http':
            http.append({'i': len(http), 't': t, 'm': h.get('http_method', ''), 'u': h.get('url', ''),
                         'st': str(h.get('status')), 'f': f, 'x': x})
            continue
        if x is None:
            if et == 'drop':
                drops_flow.add(f)
            elif in_r2(t):
                ref['alert 중 tx_id 없음(r2)'] += 1
            continue
        r = tx[(f, x)]
        r['t'].append(t)
        if et == 'alert':
            r['act'][(j.get('alert') or {}).get('action')] += 1
        else:
            r['drop'] += 1
        if h.get('http_method') and h.get('url'):
            r['mu'][(h['http_method'], h['url'])] += 1
            r['proto'][h.get('protocol')] += 1
    by_k = defaultdict(list)
    for h in http:
        by_k[k_of(h['m'], h['u'])].append(h)
    http_tx = {(h['f'], h['x']) for h in http}

    # 분류기 검증(채점 전): P1 전체에서 eve http가 있는 웹 줄
    p1 = list(csv.DictReader(open(PAIR + 'P1.csv', encoding='utf-8')))
    val = Counter()
    for w in p1:
        if not w['w_k']:
            val['줄 해시 없음(파싱 불가)'] += 1
            continue
        hs = by_k.get(w['w_k'])
        if not hs:
            val['eve http 없음'] += 1
            continue
        val['같음' if gs.classify(hs[0]['m'], apache_escape(hs[0]['u'])) == w['w_type'] else '다름'] += 1
    if val['다름']:
        die(5, f'분류기 검증 실패 {dict(val)}')

    # 서버 도달
    keymap = json.load(open(PAIR + 'keymap.json', encoding='utf-8'))
    web = [w for w in p1 if w['rnd'] == 'r2' and w['w_type'] in ATTACK]
    pick = {}
    for w in web:
        c = [h for h in by_k.get(w['w_k'], []) if abs(math.floor(h['t']) - int(float(w['w_t']))) <= 2]
        if len(c) > 1:
            c = [h for h in c if h['st'] == w['w_code']]
        if len(c) != 1:
            die(4, '짝 1:1 아님')
        pick[w['key']] = c[0]
    if len({h['i'] for h in pick.values()}) != len(pick):
        die(4, '짝 충돌')
    reached = []
    for w in web:
        h = pick[w['key']]
        m, u = h['m'], apache_escape(h['u'])
        if line_key(m, u) != w['w_k']:
            die(4, '줄 해시 다름')
        sur = {'경보': '경보만', '경보 없음': '경보 없음'}.get(keymap[w['key']]['grp'])
        r = tx.get((h['f'], h['x']))
        eve_sur = ('차단' if r and (r['drop'] or any(a != 'allowed' for a in r['act'])) else
                   '경보만' if r and r['act'] else '경보 없음')
        if sur is None or eve_sur != sur:
            die(4, 'Suricata 결과가 keymap과 eve에서 다름')
        ref['서버 도달 흐름의 tx 없는 drop'] += h['f'] in drops_flow
        reached.append({'k': w['w_k'], 'm': m, 'u': u, 'typ': w['w_type'], 'sur': sur, 'part': '서버 도달'})

    # IPS 차단
    unrest, nonatk, blocked = Counter(), defaultdict(lambda: {'req': 0, 'keys': set()}), []
    tool_blk = Counter()
    for key, r in tx.items():
        if not (r['drop'] or any(a != 'allowed' for a in r['act'])) or not in_r2(min(r['t'])):
            continue
        if key in http_tx:
            ref['차단 tx인데 http 기록 있음(제외)'] += 1
            continue
        ref['차단 tx'] += 1
        if not r['mu']:
            unrest['복원 불가(값 없음)'] += 1
            continue
        if len(r['mu']) > 1:
            unrest['복원 불가(불일치)'] += 1
            continue
        (m0, u0), = r['mu'].keys()
        proto = r['proto'].most_common(1)[0][0]
        got = restore(prod, m0, u0, proto)
        if got is None:
            unrest['복원 불가(파싱)'] += 1
            continue
        if got != (m0, apache_escape(u0)):
            ref['파싱 결과가 eve 값과 다름(파싱 결과로 채점)'] += 1
        m, u = got
        typ = gs.classify(m, u)
        if classify_plus(gs, m, u) != typ:
            ref['+ 공백 디코딩이면 분류 달라지는 차단 요청'] += 1
        k = line_key(m, u)
        if typ not in ATTACK:
            nonatk[typ]['req'] += 1
            nonatk[typ]['keys'].add(k)
            continue
        tool_blk[typ] += 1
        blocked.append({'k': k, 'm': m, 'u': u, 'typ': typ, 'sur': '차단', 'part': '차단'})

    # 채점(점수 숫자는 여기서만, 곧바로 38 이상 여부로 바꿈)
    allreq = reached + blocked
    risks = prod['scorer'].risks([(r['m'], r['u']) for r in allreq])
    per_key = {}
    for r, v in zip(allreq, risks):
        if per_key.setdefault(r['k'], v) != v:
            die(4, '같은 줄 점수 다름')
        r['ai'] = v >= THRESHOLD
    del risks, per_key
    ktyp = defaultdict(set)
    for r in allreq:
        ktyp[r['k']].add(r['typ'])
    if any(len(v) > 1 for v in ktyp.values()):
        die(4, '같은 줄 유형 다름')
    for r in allreq:
        r.pop('m')
        r.pop('u')

    t1, t2, t2_absent, t2d, tot, fr = tables(allreq, ATTACK)

    # 5. 서버 도달 대조
    rs = tables(reached, ATTACK)
    t5 = {'경보 없음': (rs[0]['경보 없음']['req'], rs[0]['경보 없음']['ge38_req']),
          '경보만': (rs[0]['경보만']['req'], rs[0]['경보만']['ge38_req']),
          'lines': (rs[4]['lines'], rs[4]['ge38_lines'])}
    t5_ok = {k: t5[k] == EXPECT[k] for k in EXPECT}
    p2_cmp, p2_bad = [], 0
    g2 = {'경보 있음': '경보만', '경보 없음': '경보 없음'}
    p2_rows = [r for r in csv.DictReader(open(PAIR + 'P2.csv', encoding='utf-8'))
               if r['row'] == 'grp2' and r['rnd'] == 'r2' and r['typ'] in ATTACK]
    seen_cells = set()
    for row in p2_rows:
        sur = g2.get(row['grp2'])
        sel = [r for r in reached if r['typ'] == row['typ'] and r['sur'] == sur] if sur else []
        s = stat(sel)
        same = all(int(row[f]) == s[f] for f in ('req', 'ge38_req', 'lines', 'ge38_lines'))
        p2_bad += not same
        seen_cells.add((row['typ'], sur))
        p2_cmp.append({'유형': row['typ'], '묶음': row['grp2'], 'P2': [int(row[f]) for f in ('req', 'ge38_req', 'lines', 'ge38_lines')],
                       '재채점': [s[f] for f in ('req', 'ge38_req', 'lines', 'ge38_lines')], '같음': same})
    missing_cells = sorted({(r['typ'], r['sur']) for r in reached} - seen_cells)
    p2_bad += len(missing_cells)
    unsure = {}
    for p in UNSURE:
        ks = {r['k'] for r in reached if r['k'].startswith(p)}
        if len(ks) != 1:
            die(4, '미확인 줄 해시를 하나로 못 찾음')
        k = ks.pop()
        unsure[p] = '예' if next(r['ai'] for r in reached if r['k'] == k) else '아니오'
    match_all = all(t5_ok.values()) and p2_bad == 0

    # 6. 한계
    excl = {'복원 불가': dict(unrest), '복원 불가 합': sum(unrest.values()),
            '공격 유형 아닌 차단 요청': {t: {'lines': len(v['keys']), 'req': v['req']} for t, v in sorted(nonatk.items())},
            '차단 tx인데 http 기록 있음(제외)': ref['차단 tx인데 http 기록 있음(제외)']}
    oos = [r for r in allreq if r['typ'] in OUT_SCOPE]
    ins = [r for r in allreq if r['typ'] not in OUT_SCOPE]
    so, si = stat(oos), stat(ins)
    scope = {'범위 밖 유형(SQL 삽입 전체 + 민감 파일)': so,
             '유형별': {t: stat([r for r in allreq if r['typ'] == t]) for t in OUT_SCOPE},
             '비중(줄)': pct(so['lines'], tot['lines']), '비중(건수)': pct(so['req'], tot['req']),
             '범위 밖 유형을 뺀 탐지율(참고)': si}
    tool = {t: {'툴 연결 오류': v.get('conn_err'), '차단 공격 건수(이 분류)': tool_blk.get(t, 0)}
            for t, v in params['tool_r2'].items() if isinstance(v, dict)}

    # 줄별 표(원문·점수 없음)
    by = defaultdict(lambda: {'typ': None, 'n': Counter(), 'ai': None})
    for r in allreq:
        e = by[r['k']]
        e['typ'], e['ai'] = r['typ'], r['ai']
        e['n'][r['sur']] += 1
    k8 = Counter(k[:8] for k in by)
    if any(v > 1 for v in k8.values()):
        die(4, '줄 해시 앞 8자 겹침')
    buf = io.StringIO()
    cw = csv.writer(buf, lineterminator='\n')
    cw.writerow(['줄 해시 앞 8자', '공격 유형', '차단 건수', '경보만 건수', '경보 없음 건수', '합계', 'AI 38 이상'])
    for k, e in sorted(by.items(), key=lambda kv: (kv[1]['typ'], kv[0])):
        cw.writerow([k[:8], e['typ']] + [e['n'][s] for s in SURS] + [sum(e['n'].values()), '예' if e['ai'] else '아니오'])

    out = {'기준': '00_criteria.md', '모델 sha256': MODEL_SHA, '채점 코드 묶음 sha256': prod['code_sha256'], '버전': prod['versions'],
           '분류기 검증(P1 웹 줄)': dict(val),
           '1 Suricata 결과별': t1, '2 공격 유형별': t2, '2 없는 유형': t2_absent, '2 유형×결과': t2d,
           '3 전체': tot, '4 네 칸': fr,
           '5 서버 도달 대조': {'재채점': {k: list(v) for k, v in t5.items()}, '기대': {k: list(v) for k, v in EXPECT.items()},
                          '같음': t5_ok, 'P2 행': p2_cmp, 'P2에 없는 칸': missing_cells, '미확인 두 줄': unsure,
                          '판정': '대조 일치' if match_all else '대조 불일치'},
           '6 한계': {'분모에서 뺀 것': excl, '모델 범위 밖 유형': scope, '툴 응답 대조(참고)': tool},
           '참고 수': dict(ref), '건수 구성': {'서버 도달': len(reached), '차단(복원·공격 유형)': len(blocked)},
           'MemAvailable 시작 MB': mem0, '최대 RSS MB': round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}
    old = os.umask(0o077)
    for path, data in ((OUT_JSON, json.dumps(out, ensure_ascii=False, indent=1) + '\n'), (OUT_LINES, buf.getvalue())):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(data)
    os.umask(old)

    # 화면: 집계만
    show = lambda s: f"{s['lines']}줄 {s['req']}건, 38 이상 {s['ge38_lines']}줄 {s['ge38_req']}건({s['rate_lines']} / {s['rate_req']})"
    print('분류기 검증', dict(val))
    print('구성: 서버 도달', len(reached), '차단(복원·공격)', len(blocked), '복원 불가', dict(unrest), '공격 아닌 차단',
          {t: v['req'] for t, v in nonatk.items()})
    for s in SURS:
        print('1', s, show(t1[s]))
    print('1 결과 둘 이상 걸친 줄', t1['결과 둘 이상에 걸친 줄'])
    for t, s in t2.items():
        print('2', t, show(s))
    print('2 없는 유형', t2_absent)
    print('3 전체', show(tot))
    print('4 건수', fr['건수'], '줄', fr['줄'], '섞인 줄', fr['Suricata 판정 섞인 줄'])
    print('5', {k: (t5[k], '같음' if t5_ok[k] else '다름') for k in EXPECT}, 'P2 다른 행', p2_bad, '두 줄', unsure,
          '판정', out['5 서버 도달 대조']['판정'])
    print('6 범위 밖', show(so), '비중', scope['비중(줄)'], scope['비중(건수)'], '/ 뺀 나머지', show(si))
    print('참고', dict(ref), 'MemAvailable 시작', mem0, 'MB, 최대 RSS', out['최대 RSS MB'], 'MB')
    for p in (OUT_JSON, OUT_LINES):
        print(p, oct(os.stat(p).st_mode & 0o777), sha256f(p)[:8])
    sys.exit(0 if match_all else 9)


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
    elif sys.argv[1:] == ['--run']:
        run()
    else:
        die(2, '사용법: --selftest 또는 --run')
