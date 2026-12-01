#!/usr/bin/env python3
"""Artex 3차 채점(같은 폴더 00_criteria.md 13fc86c8… 그대로). 운영 m3_final과 불합격 후보 m3_cand(참고)를 같은 요청에 기준점 38로 나란히 낸다.
- 요청 복원·짝짓기·Suricata 결과는 2차 고정 score_all.py(b1c3e439)·rules_pair.md(5177a8c7)와 같은 방식이다.
- 분류는 규칙 v2(이 폴더 rules_web.tsv)이고, v1은 참고로만 센다. 분류기 코드는 gen_spl.py(82b6bbaf) 그대로다.
- m3_final은 /opt 사본(score_all.load_prod, 운영 시작 검사 포함)으로, 후보는 cand_risk.py(.venv-ml)로 채점한다. 두 쪽 모두 38 이상 여부만 쓴다.
화면·출력에는 집계, 줄 해시 앞 8자, 줄별 38 이상 여부만 낸다. 요청줄 원문·점수 숫자·UA는 쓰지 않는다.

  실데이터(1회):
  /opt/fiveeyes-ml/venv/bin/python -I -B score3.py --run --normal-start '2026-12-01 HH:MM:SS' --normal-end '…' \
      --artex-start '…' --artex-end '…' --web WEB.csv --eve EVE.json --out OUTDIR
  자체 시험(2차 자료와 가짜 줄만, 3차 자료 안 읽음):
  /opt/fiveeyes-ml/venv/bin/python -I -B score3.py --selftest
웹 입력 CSV 열: epoch, cd, host, _raw(it는 있어도 됨). 시각 인자는 KST 'YYYY-MM-DD HH:MM:SS' 또는 epoch.
"""
import argparse, csv, hashlib, importlib.util, json, math, os, re, socket, subprocess, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl

W = os.path.dirname(os.path.abspath(__file__))
FE = '/home/five/fe-ml/'
A2 = FE + 'tmp/ml1_observe/artex2_20261127/'
PAIR = FE + 'tmp/ml1_observe/artex_pair_20261127/'
SA = FE + 'tmp/ml1_observe/artex2_ai_only_20261201/score_all.py'
VENV_ML = FE + '.venv-ml/bin/python'
HOST = 'five-VMware-Virtual-Platform'
ARTEX, NORMAL = '10.10.10.101', '10.10.10.102'
T = 38
REF = '내부 주소 값(참고)'
SURS = ('차단', '경보만', '경보 없음', '판정 불가')
KST = timezone(timedelta(hours=9))
SHA = {SA: 'b1c3e439072f4ada2a80c8f80b631857a87c47ea90350de3b3aa45f16150b3e2',
       A2 + 'gen_spl.py': '82b6bbaf20f23362a954435f47815e5e8ce631659b0b225c728c9b914a878232',
       A2 + 'rules_web.tsv': 'e5d36cfd2dfaa29d817b96f765832ba0251255ab3d265ef591cbc514b84be921',
       A2 + 'params.json': 'd06c240785a6ae1dca36c9331c67dfaeef56190b3843adc2377c6327adaf1490',
       os.path.join(W, 'rules_web.tsv'): '3778b85130adb117adea80786566116c5e4cdc579e049c6d644b20ebbd54e192',
       os.path.join(W, '00_criteria.md'): '13fc86c8742f8e188953528437b4ca4c38a6685e5c306e5eb9f1dbe76cd36f9b',
       os.path.join(W, 'cand_risk.py'): '532aa28d0565f061dcda8bfc4f3630c923343fcc6efdfa6322c090ced4f0b1f9',
       FE + 'data/j4/dataset.csv': 'c0c3875d48ed4352555d8c5eaae14658fe7bca5842506286f6bdbe5e10ca2289',
       FE + 'data/j4/real_normal_n1.csv': 'c5ac310c30ac92d7f644a45b55c049f47d92c7bfe58fd20e5aa30ae8c6998c20',
       FE + 'data/j7/dataset.csv': 'b6d45b5c'}


def die(code, msg):
    print('멈춤:', msg)
    sys.exit(code)


def sha256f(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def check_inputs():
    if socket.gethostname() != HOST:
        die(2, 'hostname 다름')
    for p, want in SHA.items():
        got = sha256f(p)
        if not got.startswith(want):
            die(3, f'고정 파일 sha 다름: {os.path.basename(p)}')
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:') and int(line.split()[1]) // 1024 < 600:
            die(7, 'MemAvailable 600MB 미만')


def ptime(s):
    s = str(s).strip()
    if re.fullmatch(r'\d{9,11}(\.\d+)?', s):
        return float(s)
    return datetime.strptime(s, '%Y-%m-%d %H:%M:%S').replace(tzinfo=KST).timestamp()


def kst(t):
    return datetime.fromtimestamp(t, KST).strftime('%Y-%m-%d %H:%M:%S')


def pct(a, b):
    return '해당 없음' if b == 0 else f'{100 * a / b:.1f}%'


def load():
    spec = importlib.util.spec_from_file_location('score_all_fixed', SA)
    sa = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sa)

    def gen(folder):
        ns, saved = {}, sys.argv
        sys.argv = ['gen_spl.py', folder]
        exec(compile(open(A2 + 'gen_spl.py', encoding='utf-8').read(), 'gen_spl.py', 'exec'), ns)
        sys.argv = saved
        ns['rules']()
        return ns
    return sa, gen(A2), gen(W + '/')


# ------------------------------------------------------------------------------------------------ 학습 자료(6절 7번)
def train_sets(j2):
    import numpy as np
    import pandas as pd
    from sklearn.model_selection import StratifiedGroupKFold
    kk = lambda m, u: m.upper() + ' ' + j2.normalize(u, digits=False)
    out = {}
    ds = pd.read_csv(FE + 'data/j4/dataset.csv', dtype=str, keep_default_na=False)
    base = ds[ds['set'].isin(['A_pub', 'B_syn'])].copy()
    base['j2_id'] = base['src'].str[3:].astype(int)
    base = base.sort_values('j2_id').reset_index(drop=True)
    outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=j2.SEED).split(
        np.zeros(len(base)), base['label'].astype(int).to_numpy(), base['group'].to_numpy()))
    val_i = set(outer[0][1])
    tr = base[[i not in val_i for i in range(len(base))]]
    if len(tr) != 6525 + 2175:
        die(4, 'm3_final 학습 분할 다름')
    real = [r for r in csv.DictReader(open(FE + 'data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
    m3 = {'kk': {kk(m, u) for m, u in zip(tr['method'], tr['uri'])} | {kk(r['method'], r['uri']) for r in real}}
    j7d = pd.read_csv(FE + 'data/j7/dataset.csv', dtype=str, keep_default_na=False)
    t7 = j7d[j7d['part'].isin(['fit', 'cal'])]
    cd = {'kk': {kk(m, u) for m, u in zip(t7['method'], t7['uri'])}}
    for name, d, df in (('m3', m3, tr), ('cand', cd, t7)):
        ap = df[df['set'] == 'A_pub']
        suf = ap['group'].str.split('|', n=1).str[1]
        d['vals'] = {s for s, t in zip(suf, ap['type']) if t != '민감 파일' and s}
        d['paths'] = {s for s, t in zip(suf, ap['type']) if t == '민감 파일' and s}
        out[name] = d
    out['_kk'] = kk
    return out


def same_as_train(req, ts, j2):
    m, u = req['m'], req['u']
    path, _, query = u.partition('?')
    a = ts['_kk'](m, u)
    vals = [j2.norm_value(v) for _, v in parse_qsl(query, keep_blank_values=True)]
    res = {}
    for name in ('m3', 'cand'):
        d = ts[name]
        ga = a in d['kk']
        na = any(v and v in d['vals'] for v in vals) or j2.norm_value(path) in d['paths']
        res[name] = (ga, na)
    return res


# ------------------------------------------------------------------------------------------------ 집계
def stat(rs, f):
    keys = {r['k'] for r in rs}
    kg = {r['k'] for r in rs if r[f]}
    n, g = len(rs), sum(1 for r in rs if r[f])
    return {'줄': len(keys), '38 이상 줄': len(kg), '비율(줄)': pct(len(kg), len(keys)), '건수': n, '38 이상 건수': g, '비율(건수)': pct(g, n)}


def four(rs, f):
    rs = [r for r in rs if r['sur'] != '판정 불가']
    cell = lambda s, a: '둘 다 잡음' if s and a else 'Suricata만' if s else 'AI만' if a else '둘 다 놓침'
    req = Counter(cell(r['sur'] != '경보 없음', r[f]) for r in rs)
    by = defaultdict(list)
    for r in rs:
        by[r['k']].append(r)
    ln, mixed = Counter(), 0
    for v in by.values():
        c = {x['sur'] != '경보 없음' for x in v}
        mixed += len(c) > 1
        ln[cell(True in c, v[0][f])] += 1
    names = ('Suricata만', 'AI만', '둘 다 잡음', '둘 다 놓침')
    return {'건수': {n: req[n] for n in names}, '줄': {n: ln[n] for n in names}, 'Suricata 판정 섞인 줄': mixed}


def tables(rs, f, types):
    return {'전체': stat(rs, f), 'Suricata 결과별': {s: stat([r for r in rs if r['sur'] == s], f) for s in SURS if any(r['sur'] == s for r in rs)},
            '유형별': {t: stat([r for r in rs if r['typ'] == t], f) for t in types if any(r['typ'] == t for r in rs)}}


def agree(rs):
    lines = {}
    for r in rs:
        lines[r['k']] = (r['typ'], r['m3'], r['cand'])
    n = Counter(('둘 다' if a and b else 'm3_final만' if a else '후보만' if b else '둘 다 못 잡음') for _, a, b in lines.values())
    q = Counter(('둘 다' if r['m3'] and r['cand'] else 'm3_final만' if r['m3'] else '후보만' if r['cand'] else '둘 다 못 잡음') for r in rs)
    return {'줄': dict(n), '건수': dict(q),
            '후보만 잡은 줄': sorted(f'{k[:8]} {t}' for k, (t, a, b) in lines.items() if b and not a),
            'm3_final만 잡은 줄': sorted(f'{k[:8]} {t}' for k, (t, a, b) in lines.items() if a and not b)}


# ------------------------------------------------------------------------------------------------ 본 처리
def core(web_rows, eve_path, nwin, awin, sa, g1, g2, prod):
    j2 = prod['j2']
    ATTACK = json.load(open(A2 + 'params.json', encoding='utf-8'))['attack_types']
    info = Counter()
    # 웹 줄
    art, normal = [], []
    for w in web_rows:
        t = float(w['epoch'])
        mt = j2.REX.match(w['_raw'])
        ip = mt.group('c_ip') if mt else w['_raw'].split(' ', 1)[0]
        if ip == ARTEX and awin[0] <= t <= awin[1]:
            if not mt:
                info['Artex 웹 줄 파싱 불가'] += 1
                continue
            art.append({'t': t, 'key': w.get('cd', ''), 'm': mt.group('c_method'), 'u': mt.group('c_uri'), 'st': mt.group('c_status')})
        elif ip == NORMAL and nwin[0] <= t <= nwin[1]:
            if not mt:
                info['정상 줄 파싱 불가'] += 1
                continue
            normal.append({'m': mt.group('c_method'), 'u': mt.group('c_uri')})
        elif ip in (ARTEX, NORMAL):
            info[('Artex' if ip == ARTEX else '정상') + ' 줄 구간 밖(뺌)'] += 1
    info['Artex 웹 줄'] = len(art)
    info['정상 줄'] = len(normal)
    # eve
    http, tx = [], defaultdict(lambda: {'t': [], 'act': Counter(), 'drop': 0, 'mu': Counter(), 'proto': Counter()})
    for line in open(eve_path, encoding='utf-8'):
        if not line.strip():
            continue
        j = json.loads(line)
        et = j.get('event_type')
        if et not in ('http', 'alert', 'drop') or ARTEX not in (j.get('src_ip'), j.get('dest_ip')):
            continue
        t = sa.epoch(j['timestamp'])
        f, x = j.get('flow_id'), j.get('tx_id')
        h = j.get('http') if isinstance(j.get('http'), dict) else {}
        if et == 'http':
            http.append({'i': len(http), 't': t, 'm': h.get('http_method', ''), 'u': h.get('url', ''), 'st': str(h.get('status')), 'f': f, 'x': x})
            continue
        if x is None:
            info['eve tx_id 없는 ' + et] += 1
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
        by_k[sa.k_of(h['m'], h['u'])].append(h)
    http_tx = {(h['f'], h['x']) for h in http}
    # 짝짓기(rules_pair.md)
    pick = {}
    for i, w in enumerate(art):
        w['k'] = sa.line_key(w['m'], w['u'])
        c = [h for h in by_k.get(w['k'], []) if abs(math.floor(h['t']) - int(w['t'])) <= 2]
        if len(c) > 1:
            c = [h for h in c if h['st'] == w['st']]
        if len(c) == 1:
            pick[i] = c[0]
        elif not c:
            info['짝: 웹에만'] += 1
        else:
            info['짝: 모호'] += 1
    used = Counter(h['i'] for h in pick.values())
    for i in [i for i, h in pick.items() if used[h['i']] > 1]:
        del pick[i]
        info['짝: 모호(충돌)'] += 1
    info['짝'] = len(pick)
    reqs = []
    for i, w in enumerate(art):
        typ, t1 = g2['classify'](w['m'], w['u']), g1['classify'](w['m'], w['u'])
        if i in pick:
            r = tx.get((pick[i]['f'], pick[i]['x']))
            sur = '차단' if r and (r['drop'] or any(a != 'allowed' for a in r['act'])) else '경보만' if r and r['act'] else '경보 없음'
        else:
            sur = '판정 불가'
        reqs.append({'k': w['k'], 'm': w['m'], 'u': w['u'], 'typ': typ, 'v1': t1, 'sur': sur, 'part': '서버 도달'})
    # 차단 요청 복원
    for key, r in tx.items():
        if not (r['drop'] or any(a != 'allowed' for a in r['act'])) or not (awin[0] <= min(r['t']) <= awin[1]):
            continue
        if key in http_tx:
            info['차단 tx인데 http 기록 있음(뺌)'] += 1
            continue
        info['차단 tx'] += 1
        if len(r['mu']) != 1:
            info['복원 불가(' + ('값 없음' if not r['mu'] else '불일치') + ')'] += 1
            continue
        (m0, u0), = r['mu'].keys()
        mt = j2.REX.match(sa.FAKE_PREFIX + sa.apache_escape(m0 + ' ' + u0 + ' ' + (r['proto'].most_common(1)[0][0] or 'HTTP/1.1')) + sa.FAKE_SUFFIX)
        if not mt:
            info['복원 불가(파싱)'] += 1
            continue
        m, u = mt.group('c_method'), mt.group('c_uri')
        reqs.append({'k': sa.line_key(m, u), 'm': m, 'u': u, 'typ': g2['classify'](m, u), 'v1': g1['classify'](m, u), 'sur': '차단', 'part': '차단'})
    info['유형(v2) 요청'] = dict(Counter(r['typ'] for r in reqs))
    atk = [r for r in reqs if r['typ'] in ATTACK]
    ref = [r for r in reqs if r['typ'] == REF]
    # 채점(점수 숫자는 여기서만)
    sc = atk + ref
    nrm = [{'k': sa.line_key(n['m'], n['u']), 'm': n['m'], 'u': n['u']} for n in normal]
    pairs = [(r['m'], r['u']) for r in sc + nrm]
    rm = prod['scorer'].risks(pairs) if pairs else []
    flags_m = [v >= T for v in rm]
    del rm
    p = subprocess.run([VENV_ML, '-I', os.path.join(W, 'cand_risk.py')], input=json.dumps(pairs), capture_output=True, text=True)
    if p.returncode != 0:
        die(6, '후보 채점 실패: ' + p.stdout[-200:] + p.stderr[-200:])
    flags_c = [bool(v) for v in json.loads(p.stdout)]
    if len(flags_c) != len(pairs):
        die(6, '후보 채점 수 다름')
    for r, a, b in zip(sc + nrm, flags_m, flags_c):
        r['m3'], r['cand'] = a, b
    by_key = defaultdict(set)
    for r in sc + nrm:
        by_key[r['k']].add((r['m3'], r['cand']))
    if any(len(v) > 1 for v in by_key.values()):
        die(4, '같은 줄 판정 다름')
    # 학습과 같은 값
    ts = train_sets(j2)
    for r in sc:
        r['same'] = same_as_train(r, ts, j2)
    out = {'구성': dict(info)}
    for f, name in (('m3', 'm3_final@38'), ('cand', '불합격 후보 m3_cand@38(참고)')):
        out[name] = {'공격(v2)': {**tables(atk, f, ATTACK), '네 칸': four(atk, f)},
                     '참고 포함(공격 + 내부 주소 값)': tables(atk + ref, f, ATTACK + [REF]),
                     '내부 주소 값(참고)만': tables(ref, f, [REF])}
        same = {}
        for lab, fn in (('(가) 줄 같음', lambda r: r['same'][f][0]), ('(나) 값 같음', lambda r: r['same'][f][1]),
                        ('(가∪나)', lambda r: r['same'][f][0] or r['same'][f][1])):
            sel = [r for r in atk if fn(r)]
            same[lab] = {'줄': len({r['k'] for r in sel}), '건수': len(sel)}
        rest = [r for r in atk if not (r['same'][f][0] or r['same'][f][1])]
        same['(가∪나) 뺀 탐지율'] = tables(rest, f, ATTACK)
        out[name]['학습과 같은 값(공격)'] = same
        nl = {}
        for r in nrm:
            nl.setdefault(r['k'], []).append(r[f])
        nlg = sum(1 for v in nl.values() if v[0])
        nrg = sum(1 for r in nrm if r[f])
        out[name]['정상 트래픽 오경보'] = {'행': len(nrm), '줄': len(nl), '38 이상 줄': nlg, '38 이상 행': nrg, '비율(줄)': pct(nlg, len(nl)),
                                    '비율(행)': pct(nrg, len(nrm)), '줄 기준 1% 이하(참고)': (nlg <= len(nl) // 100) if nl else None}
    out['두 모델 대조(공격 v2)'] = agree(atk)
    out['두 모델 대조(참고 포함)'] = agree(atk + ref)
    v1c = Counter(r['v1'] for r in reqs)
    out['분류 v1 대비'] = {'v1 SSRF 건수': v1c.get('SSRF', 0), 'v1 SSRF 줄': len({r['k'] for r in reqs if r['v1'] == 'SSRF'}),
                        'v2 SSRF 건수': sum(r['typ'] == 'SSRF' for r in reqs), 'v2 내부 주소 값(참고) 건수': len(ref),
                        'v2 내부 주소 값(참고) 줄': len({r['k'] for r in ref}),
                        'v1→v2 바뀐 건수': dict(Counter(f"{r['v1']}→{r['typ']}" for r in reqs if r['v1'] != r['typ']))}
    flags = {}
    for r in sc:
        e = flags.setdefault(r['k'], {'구분': '공격' if r['typ'] != REF else '참고', '유형': r['typ'], **{s: 0 for s in SURS},
                                      'm3_final': r['m3'], '후보': r['cand'], '학습같음 m3': any(r['same']['m3']), '학습같음 후보': any(r['same']['cand'])})
        e[r['sur']] += 1
    for r in nrm:
        e = flags.setdefault(r['k'], {'구분': '정상', '유형': '정상', **{s: 0 for s in SURS}, 'm3_final': r['m3'], '후보': r['cand'],
                                      '학습같음 m3': '', '학습같음 후보': ''})
    return out, flags


def write_outputs(outdir, out, flags, inputs_meta):
    old = os.umask(0o077)
    k8 = Counter(k[:8] for k in flags)
    if any(v > 1 for v in k8.values()):
        die(4, '줄 해시 앞 8자 겹침')
    cols = ['줄 해시 앞 8자', '구분', '유형'] + [f'{s} 건수' for s in SURS] + ['m3_final 38 이상', '후보 38 이상(참고)', '학습같음 m3', '학습같음 후보']
    yn = lambda v: '예' if v is True else '아니오' if v is False else ''
    rows = [cols] + [[k[:8], e['구분'], e['유형']] + [e[s] for s in SURS] + [yn(e['m3_final']), yn(e['후보']), yn(e['학습같음 m3']), yn(e['학습같음 후보'])]
                     for k, e in sorted(flags.items(), key=lambda kv: (kv[1]['구분'], kv[1]['유형'], kv[0]))]
    import io
    buf = io.StringIO()
    csv.writer(buf, lineterminator='\n').writerows(rows)
    for name, data in (('out_3cha.json', json.dumps({'입력': inputs_meta, **out}, ensure_ascii=False, indent=1) + '\n'), ('lines_flags.csv', buf.getvalue())):
        fd = os.open(os.path.join(outdir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(fd, 'w', encoding='utf-8') as h:
            h.write(data)
    os.umask(old)
    return {n: sha256f(os.path.join(outdir, n))[:8] for n in sorted(os.listdir(outdir))}


def input_manifest(outdir, paths):
    meta, lines = {}, []
    for label, p in paths.items():
        n = sum(1 for _ in open(p, 'rb'))
        s = sha256f(p)
        meta[label] = {'경로': p, 'sha256': s, '줄': n}
        lines.append(f'{s}  {p}\n')
    fd = os.open(os.path.join(outdir, 'MANIFEST_3차입력.sha256'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    os.write(fd, ''.join(lines).encode())
    os.close(fd)
    return meta


def summary(out):
    for name in ('m3_final@38', '불합격 후보 m3_cand@38(참고)'):
        v = out[name]
        a, rf, nm = v['공격(v2)']['전체'], v['참고 포함(공격 + 내부 주소 값)']['전체'], v['정상 트래픽 오경보']
        print(f"{name}: 공격 {a['38 이상 줄']}/{a['줄']}줄 {a['38 이상 건수']}/{a['건수']}건 | 참고 포함 {rf['38 이상 줄']}/{rf['줄']}줄 "
              f"{rf['38 이상 건수']}/{rf['건수']}건 | 정상 {nm['38 이상 줄']}/{nm['줄']}줄 {nm['38 이상 행']}/{nm['행']}행")
    print('두 모델 대조(공격)', out['두 모델 대조(공격 v2)']['줄'], '| 구성', {k: v for k, v in out['구성'].items() if k != '유형(v2) 요청'})


# ------------------------------------------------------------------------------------------------ 실행
def run(a):
    check_inputs()
    if os.path.exists(a.out):
        die(8, '출력 폴더 이미 있음')
    nwin = (ptime(a.normal_start), ptime(a.normal_end))
    awin = (ptime(a.artex_start) - 300, ptime(a.artex_end) + 300)
    if not (nwin[0] < nwin[1] < ptime(a.artex_start) < ptime(a.artex_end)):
        die(2, '시각 순서 이상(정상 시작 < 정상 끝 < Artex 시작 < Artex 끝)')
    os.makedirs(a.out, mode=0o700)
    meta = {'정상 구간': [kst(nwin[0]), kst(nwin[1])], 'Artex 구간(±300초)': [kst(awin[0]), kst(awin[1])]}
    meta['파일'] = input_manifest(a.out, {'웹': os.path.abspath(a.web), 'eve': os.path.abspath(a.eve)})   # 입력 sha를 먼저 고정
    sa, g1, g2 = load()
    prod = sa.load_prod()
    web = list(csv.DictReader(open(a.web, encoding='utf-8', newline='')))
    out, flags = core(web, a.eve, nwin, awin, sa, g1, g2, prod)
    shas = write_outputs(a.out, out, flags, meta)
    summary(out)
    print('출력', a.out, shas)


def selftest():
    check_inputs()
    sa, g1, g2 = load()
    prod = sa.load_prod()
    j2 = prod['j2']
    ok = Counter()
    # 가짜 줄: 복원·분류
    for x in g1['T0']:
        m, u = x.split(' ', 1)
        mt = j2.REX.match(sa.FAKE_PREFIX + sa.apache_escape(m + ' ' + u + ' HTTP/1.1') + sa.FAKE_SUFFIX)
        ok['복원 그대로' if mt and (mt.group('c_method'), mt.group('c_uri')) == (m, sa.apache_escape(u)) else '복원 다름'] += 1
        a, b = g1['classify'](m, u), g2['classify'](m, u)
        ok['v1=v2' if a == b else 'v1→v2 SSRF→참고' if (a, b) == ('SSRF', REF) else 'v1·v2 의도 밖 다름'] += 1
    # 2차 웹 줄 다시 만들기(P1 시각·코드 + eve http 요청줄). 원문은 test 폴더 파일(0400)에만
    tdir = os.path.join(W, 'selftest')
    if os.path.exists(tdir):
        die(8, 'selftest 폴더 이미 있음')
    os.makedirs(tdir, mode=0o700)
    by_k = {}
    for line in open(PAIR + 'eve_artex_20261126_27.json', encoding='utf-8'):
        j = json.loads(line)
        h = j.get('http') if isinstance(j.get('http'), dict) else {}
        if j.get('event_type') == 'http' and ARTEX in (j.get('src_ip'), j.get('dest_ip')):
            by_k.setdefault(sa.k_of(h.get('http_method', ''), h.get('url', '')), (h.get('http_method', ''), h.get('url', '')))
    R2 = (1795746300, 1795752900)
    rows = []
    for w in csv.DictReader(open(PAIR + 'P1.csv', encoding='utf-8')):
        if w['rnd'] != 'r2':
            continue
        t = int(float(w['w_t']))
        ts_ = datetime.fromtimestamp(t, KST).strftime('%d/%b/%Y:%H:%M:%S +0900')
        if w['w_k'] and w['w_k'] in by_k:
            m, u = by_k[w['w_k']]
            raw = f'{ARTEX} - - [{ts_}] "{sa.apache_escape(m + " " + u + " HTTP/1.1")}" {w["w_code"]} 0 "-" "selftest"'
        else:
            raw = f'{ARTEX} - - [{ts_}] "-" {w["w_code"] or 408} 0 "-" "-"'
        rows.append({'epoch': str(t), 'cd': w['key'].split(':', 1)[1], 'host': 'selftest', '_raw': raw})
    fake_normal = [x for x in g1['T0'] if g2['classify'](*x.split(' ', 1)) in ('공격 아님', '정찰')]
    nwin = (R2[0] - 3600, R2[0] - 600)
    for i, x in enumerate(fake_normal):
        m, u = x.split(' ', 1)
        t = nwin[0] + 60 * (i + 1)
        rows.append({'epoch': str(t), 'cd': f'0:{i}', 'host': 'selftest', '_raw': f'{NORMAL} - - [x] "{m} {u} HTTP/1.1" 200 1 "-" "selftest"'})
    rows.append({'epoch': str(nwin[0] - 10), 'cd': '0:out', 'host': 'selftest', '_raw': f'{NORMAL} - - [x] "GET / HTTP/1.1" 200 1 "-" "selftest"'})
    webp = os.path.join(tdir, 'web_2cha_rebuilt.csv')
    fd = os.open(webp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='') as h:
        cw = csv.DictWriter(h, fieldnames=['epoch', 'cd', 'host', '_raw'])
        cw.writeheader()
        cw.writerows(rows)
    out, flags = core(list(csv.DictReader(open(webp, encoding='utf-8', newline=''))), PAIR + 'eve_artex_20261126_27.json',
                      nwin, R2, sa, g1, g2, prod)
    meta = {'시험': '2차 자료(웹 줄은 P1 시각·코드와 eve 요청줄로 다시 만듦) + 가짜 정상 줄', '웹': webp, '정상 가짜 줄': len(fake_normal)}
    os.makedirs(os.path.join(tdir, 'out'), mode=0o700)
    print('시험 출력', write_outputs(os.path.join(tdir, 'out'), out, flags, meta))
    m3 = out['m3_final@38']
    cd = out['불합격 후보 m3_cand@38(참고)']
    g = lambda s: (s['38 이상 줄'], s['줄'], s['38 이상 건수'], s['건수'])
    checks = {
        'm3_final 참고 포함 39/48줄 202/268건': g(m3['참고 포함(공격 + 내부 주소 값)']['전체']) == (39, 48, 202, 268),
        'm3_final 공격(v2) 39/44줄 202/262건': g(m3['공격(v2)']['전체']) == (39, 44, 202, 262),
        '후보 참고 포함 43/48줄 254/268건(앞 참고 재채점과 같음)': g(cd['참고 포함(공격 + 내부 주소 값)']['전체']) == (43, 48, 254, 268),
        '내부 주소 값(참고) 4줄 6건': g(m3['내부 주소 값(참고)만']['전체'])[1::2] == (4, 6),
        '짝 83·모호 8·파싱 불가 1': (out['구성'].get('짝'), out['구성'].get('짝: 모호', 0) + out['구성'].get('짝: 모호(충돌)', 0),
                               out['구성'].get('Artex 웹 줄 파싱 불가')) == (83, 8, 1),
        '차단 tx 215·복원 불가 0': out['구성'].get('차단 tx') == 215 and not any(k.startswith('복원 불가') for k in out['구성']),
        '정상 가짜 줄 수·구간 밖 1': m3['정상 트래픽 오경보']['행'] == len(fake_normal) and out['구성'].get('정상 줄 구간 밖(뺌)') == 1,
        'v1 SSRF 25건 → v2 SSRF 19 + 참고 6': (out['분류 v1 대비']['v1 SSRF 건수'], out['분류 v1 대비']['v2 SSRF 건수'],
                                             out['분류 v1 대비']['v2 내부 주소 값(참고) 건수']) == (25, 19, 6),
        '가짜 줄 복원 30/30': ok['복원 그대로'] == 30, '가짜 줄 v1·v2 의도 밖 다름 0': ok['v1·v2 의도 밖 다름'] == 0}
    summary(out)
    print('가짜 줄', dict(ok))
    for k, v in checks.items():
        print(('통과 ' if v else '실패 ') + k)
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--selftest', action='store_true')
    for n in ('normal-start', 'normal-end', 'artex-start', 'artex-end', 'web', 'eve', 'out'):
        ap.add_argument('--' + n)
    a = ap.parse_args()
    if a.selftest:
        selftest()
    elif a.run and all([a.normal_start, a.normal_end, a.artex_start, a.artex_end, a.web, a.eve, a.out]):
        run(a)
    else:
        die(2, '사용법: --selftest 또는 --run과 인자 7개')
