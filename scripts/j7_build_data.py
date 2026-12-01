#!/usr/bin/env python3
"""J7: 후보 모델 데이터 생성(reports/j7/후보모델_합격기준_고정.json 750f0500… '데이터_규칙' 그대로).

- 기존 행: data/j4/dataset.csv의 A_pub·B_syn. m3_final 학습 때의 fit·cal·val 분할을 같은 방식으로 다시 계산해 그대로 둔다.
- 명령 주입: 고유 페이로드 1,400개 = PATT command-execution-unix 전부(Artex 2차 값 제외) + commix 무작위.
  기존 val·cal 명령 주입 행은 그대로 두고(그 페이로드도 1,400개에 셈), 기존 fit 명령 주입 행은 새 표본 행으로 바꾼다.
  PATT 새 페이로드는 배치 4개(값 전체 2, 기존 값 뒤 2), commix 새 페이로드는 배치 1개. 새 묶음은 fit·cal·새 val 60·20·20.
- SSRF: 기존 행 그대로 + 기존 fit·cal 묶음마다 배치 3개 더(같은 분할). val 묶음에는 더하지 않는다.
- 헷갈리는 정상(C_conf): J2 템플릿·값 생성기(j2_build_data.py의 같은 소스 줄을 그대로 실행)와 명령어 이름 단어로 4종 각 150행.
- 공개 페이로드 값이 Artex 2차 공격 요청 파라미터 값과 같으면(norm_value) 새 행과 기존 fit 행에서 뺀다.
- J2 규칙: T_* 요청줄과 같은 줄(숫자 치환 키)은 새 학습 행에서 뺀다.
- 학습 전 검사(합격 기준 '학습_전_검사')를 모두 세어 data/j7/build_gate_report.json에 쓴다. 하나라도 0이 아니면 dataset을 쓰지 않고 종료 코드 3.
화면·파일에는 집계만 낸다. 요청줄 원문은 dataset 파일에만 들어간다(기존 data/j4/dataset.csv와 같은 성격).
  .venv-ml/bin/python -I scripts/j7_build_data.py
"""
import collections, csv, hashlib, json, os, random, re, sys
from datetime import datetime
from urllib.parse import parse_qsl

os.chdir(os.path.expanduser('~/fe-ml'))
sys.path.insert(0, 'scripts')
os.umask(0o077)
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.model_selection import StratifiedGroupKFold  # noqa: E402
import j2_common as j2  # noqa: E402

SEED7 = 20261201
OUT = 'data/j7'
SHA = {'data/j4/dataset.csv': 'c0c3875d48ed4352555d8c5eaae14658fe7bca5842506286f6bdbe5e10ca2289',
       'data/j2/payloads.csv': 'a415be4d82a9932fcc3088b4d983c1dd2e456ef6f64e01cca60e16f271dea6b9',
       'data/j1/routes_params.csv': 'ff7b08b1fb1171e20f334dc72492a181e558b7ca787c42e95c231126af08a2ef',
       'scripts/j2_build_data.py': '234b9712e8326f0a0e1b369df387839af0af02e9c7346ec88dd5f74566bebc51',
       'data/j4/real_normal_n1.csv': 'c5ac310c30ac92d7f644a45b55c049f47d92c7bfe58fd20e5aa30ae8c6998c20',
       'data/j4/confirm_20261125/confirm_count_input_V01-V03.csv': '3a26dc6a9975f8ba41c34578c8cc72cca04d15939151af4ccb8ae4f91ce3b20f',
       'reports/j7/후보모델_합격기준_고정.json': None,
       'tmp/ml1_observe/artex_pair_20261127/eve_artex_20261126_27.json': '1f87f2254157e18f5ca423fd05c4b6120b6d113fbd7db204bf941e151e8dabc2',
       'tmp/ml1_observe/artex2_20261127/gen_spl.py': '82b6bbaf20f23362a954435f47815e5e8ce631659b0b225c728c9b914a878232',
       'tmp/ml1_observe/artex2_20261127/rules_web.tsv': 'e5d36cfd2dfaa29d817b96f765832ba0251255ab3d265ef591cbc514b84be921',
       'tmp/ml1_observe/artex2_20261127/params.json': 'd06c240785a6ae1dca36c9331c67dfaeef56190b3843adc2377c6327adaf1490'}
ARTEX = '10.10.10.101'
R2 = (1795746300, 1795752900)
J3M01 = (1795667907, 1795668661)
CMDWORDS = ['id', 'whoami', 'cat', 'ls', 'uname', 'wget', 'curl', 'echo', 'ping', 'nc', 'bash', 'sh', 'sleep', 'pwd', 'ncat', 'netcat',
            'nslookup', 'ifconfig', 'hostname', 'ps', 'env', 'printenv']
SEP_CMD = re.compile(r'(?:[;|&`\n\r]|\$\()\s*(?:' + '|'.join(CMDWORDS) + r')\b')
ESC = {'"': '\\"', '\\': '\\\\', '\b': '\\b', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\v': '\\v'}


def sha256(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def stop(code, msg):
    print('멈춤:', msg)
    sys.exit(code)


for p, want in SHA.items():
    got = sha256(p)
    if want is None:
        if not got.startswith('750f0500'):
            stop(2, '합격 기준 파일 sha 다름')
    elif got != want:
        stop(2, f'입력 sha 다름: {p}')
if os.path.exists(f'{OUT}/dataset.csv') or os.path.exists(f'{OUT}/build_gate_report.json'):
    stop(2, 'data/j7 출력 이미 있음')
OPTION = sys.argv[1] if len(sys.argv) > 1 else 'none'     # 겹침 처리(팀장 결정 뒤): none / ga(11/19 실제 정상은 그대로, 합성·공개만 뺌) / na(모두 뺌)

kk_of = lambda m, u: m.upper() + ' ' + j2.normalize(u, digits=False)
kd_of = lambda m, u: m.upper() + ' ' + j2.normalize(u, digits=True)
rng = random.Random(SEED7)

# ---------------------------------------------------------------- J2 템플릿·값 생성기(같은 소스 줄 실행)
src = open('scripts/j2_build_data.py', encoding='utf-8').read().splitlines(keepends=True)
i_t = next(i for i, l in enumerate(src) if l.startswith('get_templates, plain_get, post_templates = {}, [], []'))
i_r = next(i for i, l in enumerate(src) if l.startswith("report['templates']"))
i_v = next(i for i, l in enumerate(src) if l.startswith('VOCAB_KO = ['))
i_b = next(i for i, l in enumerate(src) if l.startswith('bsyn, rejected = {}, C()'))
ns = {'rng': rng, 'routes': list(csv.DictReader(open('data/j1/routes_params.csv')))}
exec(''.join(src[i_t:i_r]), ns)
exec(''.join(src[i_v:i_b]), ns)
get_templates, value, style, TEXTS, ENUMS = ns['get_templates'], ns['value'], ns['style'], ns['TEXTS'], ns['ENUMS']
templates = sorted(get_templates.items())
text_templates = [(p, q) for p, q in templates if set(q) & TEXTS]

# ---------------------------------------------------------------- 기존 데이터와 분할(j4_final_train.py와 같은 방식)
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
base = ds[ds['set'].isin(['A_pub', 'B_syn'])].copy()
base['j2_id'] = base['src'].str[3:].astype(int)
if base['j2_id'].duplicated().any():
    stop(2, 'j2_id 중복')
base = base.sort_values('j2_id').reset_index(drop=True)
y = base['label'].astype(int).to_numpy()
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=j2.SEED).split(np.zeros(len(base)), y, base['group'].to_numpy()))
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(base)), np.concatenate([val_i, cal_i]))
if (len(fit_i), len(cal_i), len(val_i)) != (6525, 2175, 2175):
    stop(2, '기존 분할이 최종 학습과 다름')
base['part'] = 'fit'
base.loc[cal_i, 'part'] = 'cal'
base.loc[val_i, 'part'] = 'val'
base['origin'] = 'j4'
rep = {'기존 분할': {f'{s} {p}': int(n) for (s, p), n in base.groupby(['set', 'part']).size().items()}}

# ---------------------------------------------------------------- Artex 1·2차 요청 kk와 2차 공격 파라미터 값
spec_ns = {}
saved_argv = sys.argv
sys.argv = ['gen_spl.py', 'tmp/ml1_observe/artex2_20261127/']
exec(compile(open('tmp/ml1_observe/artex2_20261127/gen_spl.py', encoding='utf-8').read(), 'gen_spl.py', 'exec'), spec_ns)
sys.argv = saved_argv
classify = spec_ns['classify']
ATTACK = json.load(open('tmp/ml1_observe/artex2_20261127/params.json', encoding='utf-8'))['attack_types']


def apache_escape(s):
    out = []
    for b in s.encode('utf-8'):
        c = chr(b)
        out.append(ESC[c] if c in ESC else '\\x%02x' % b if b < 0x20 or b >= 0x7f else c)
    return ''.join(out)


artex_kk, artex2_vals, n_artex = set(), set(), collections.Counter()
for line in open('tmp/ml1_observe/artex_pair_20261127/eve_artex_20261126_27.json', encoding='utf-8'):
    j = json.loads(line)
    if j.get('event_type') not in ('http', 'alert', 'drop') or ARTEX not in (j.get('src_ip'), j.get('dest_ip')):
        continue
    h = j.get('http') if isinstance(j.get('http'), dict) else {}
    if not (h.get('http_method') and h.get('url')):
        continue
    m, u = h['http_method'], apache_escape(h['url'])
    artex_kk.add(kk_of(m, u))
    t = datetime.strptime(j['timestamp'], '%Y-%m-%dT%H:%M:%S.%f%z').timestamp()
    if R2[0] <= t <= R2[1] and classify(m, u) in ATTACK:
        n_artex['2차 공격 기록'] += 1
        for _, v in parse_qsl(u.partition('?')[2], keep_blank_values=True):
            nv = j2.norm_value(v)
            if nv:
                artex2_vals.add(nv)
rep['Artex'] = {'요청 kk(1·2차 eve)': len(artex_kk), '2차 공격 파라미터 값(고유)': len(artex2_vals), **dict(n_artex)}

# ---------------------------------------------------------------- 공개 페이로드
pays = [p for p in csv.DictReader(open('data/j2/payloads.csv', encoding='utf-8')) if p['duplicate'] != '1']
gkey = lambda kind, payload: f'{kind}|{j2.norm_value(payload)}'
by_group = {}
for p in pays:
    by_group.setdefault(gkey(p['type'], p['payload']), p)
art_excl = {g for g, p in by_group.items() if j2.norm_value(p['payload']) in artex2_vals}
rep['Artex 2차 값과 같은 공개 페이로드(유형별)'] = dict(collections.Counter(by_group[g]['type'] for g in art_excl))

taken = set(zip(base['method'], base['uri']))
new_rows = []


def place(payload, append=False):
    for _ in range(40):
        tpath, params = rng.choice(templates)
        slot = rng.choice(params)
        v = (value(slot) + payload) if append else payload
        pairs = [(q, v if q == slot else value(q)) for q in params if q == slot or rng.random() < 0.5]
        uri = j2.build_uri(tpath, pairs, style())
        if ('GET', uri) not in taken:
            taken.add(('GET', uri))
            return uri
    return None


def split_groups(groups):
    g = sorted(groups)
    rng.shuffle(g)
    n = len(g)
    a, b = round(0.6 * n), round(0.8 * n)
    return {x: ('fit' if i < a else 'cal' if i < b else 'val_new') for i, x in enumerate(g)}


# 명령 주입
old_cmd = base[(base['set'] == 'A_pub') & (base['type'] == '명령 주입')]
frozen = set(old_cmd[old_cmd['part'].isin(['val', 'cal'])]['group'])
cmd_groups = {g for g, p in by_group.items() if p['type'] == '명령 주입'}
patt = {g for g in cmd_groups if 'PayloadsAllTheThings' in by_group[g]['repo']} - art_excl
new_patt = sorted(patt - frozen)
commix_pool = sorted({g for g in cmd_groups if 'SecLists' in by_group[g]['repo']} - frozen - art_excl)
n_commix = 1400 - len(frozen) - len(new_patt)
new_commix = rng.sample(commix_pool, n_commix)
rep['명령 주입 표본'] = {'기존 val·cal 묶음(고정)': len(frozen), '그중 PATT': len(frozen & patt), 'PATT 새 묶음': len(new_patt),
                     'commix 새 묶음': n_commix, '고유 페이로드 합': len(frozen) + len(new_patt) + n_commix,
                     'Artex 2차 값으로 뺀 PATT': len({g for g in cmd_groups if 'PayloadsAllTheThings' in by_group[g]['repo']} & art_excl),
                     '기존 fit 명령 주입 행(바꿈)': int((old_cmd['part'] == 'fit').sum())}
sp = split_groups(new_patt)
sp.update(split_groups(new_commix))
for g in new_patt:
    for append in (False, False, True, True):
        u = place(by_group[g]['payload'], append)
        if u:
            new_rows.append(dict(set='A_pub', group=g, label='1', type='명령 주입', method='GET', uri=u, part=sp[g], origin='j7_cmd_patt'))
for g in new_commix:
    u = place(by_group[g]['payload'])
    if u:
        new_rows.append(dict(set='A_pub', group=g, label='1', type='명령 주입', method='GET', uri=u, part=sp[g], origin='j7_cmd_commix'))

# SSRF 배치 더하기(fit·cal 묶음만)
old_ssrf = base[(base['set'] == 'A_pub') & (base['type'] == 'SSRF')]
ssrf_part = old_ssrf.groupby('group')['part'].agg(lambda s: s.iloc[0]).to_dict()
add_ssrf = 0
for g, part in sorted(ssrf_part.items()):
    if part == 'val' or g in art_excl or g not in by_group:
        continue
    for _ in range(3):
        u = place(by_group[g]['payload'])
        if u:
            new_rows.append(dict(set='A_pub', group=g, label='1', type='SSRF', method='GET', uri=u, part=part, origin='j7_ssrf_more'))
            add_ssrf += 1
rep['SSRF'] = {'기존 묶음': len(ssrf_part), '기존 묶음 분할': dict(collections.Counter(ssrf_part.values())), '더한 행': add_ssrf,
               '기존 행': len(old_ssrf)}

# 헷갈리는 정상
conf_rej = collections.Counter()
SEPS = ['; ', ' | ', ' & ', ';', '|', ' && ', ' / ', ', ']
SHORT = sorted({v for vs in ENUMS.values() for v in vs if len(v) <= 4})


def conf_ok(pairs):
    for _, v in pairs:
        if SEP_CMD.search(j2.norm_value(v)):
            return False
    return True


def make_conf(kind):
    if kind == 'cmd_param_name':
        tpath, params = rng.choice(templates)
        pairs = [(q, value(q)) for q in params if rng.random() < 0.6]
        w = rng.choice(CMDWORDS)
        pairs.insert(rng.randint(0, len(pairs)), (w, value(w)))
    elif kind == 'cmd_word_value':
        tpath, params = rng.choice(text_templates)
        slot = rng.choice([q for q in params if q in TEXTS])
        w = rng.choice(CMDWORDS)
        word = rng.choice(ns['VOCAB_EN']).split()[0]
        v = rng.choice([w, f'{word} {w}', f'{w} {word}', f'{w}{rng.randint(1, 9)}'])
        pairs = [(q, v if q == slot else value(q)) for q in params if q == slot or rng.random() < 0.5]
    elif kind == 'natural_separator':
        tpath, params = rng.choice(text_templates)
        slot = rng.choice([q for q in params if q in TEXTS])
        voc = ns['VOCAB_KO'] + ns['VOCAB_EN']
        v = rng.choice(voc) + rng.choice(SEPS) + rng.choice(voc)
        pairs = [(q, v if q == slot else value(q)) for q in params if q == slot or rng.random() < 0.5]
    else:  # short_value
        tpath, params = rng.choice(templates)
        chosen = [q for q in params if rng.random() < 0.6] or [rng.choice(params)]
        pairs = [(q, rng.choice([str(rng.randint(0, 99)), rng.choice('abcdefghxyz'), rng.choice(SHORT)])) for q in chosen]
    return tpath, pairs


conf_counts = collections.Counter()
for kind in ('cmd_param_name', 'cmd_word_value', 'natural_separator', 'short_value'):
    made, tries = 0, 0
    while made < 150 and tries < 3000:
        tries += 1
        tpath, pairs = make_conf(kind)
        if not conf_ok(pairs):
            conf_rej[f'{kind} 구분자+명령어'] += 1
            continue
        uri = j2.build_uri(tpath, pairs, style())
        if ('GET', uri) in taken:
            conf_rej[f'{kind} 중복'] += 1
            continue
        taken.add(('GET', uri))
        new_rows.append(dict(set='C_conf', group=f'C_conf|{kind}|{tpath}', label='0', type='정상', method='GET', uri=uri, part=None,
                             origin=f'j7_conf_{kind}'))
        made += 1
    conf_counts[kind] = made
cg = sorted({r['group'] for r in new_rows if r['set'] == 'C_conf'})
csp = split_groups(cg)
for r in new_rows:
    if r['set'] == 'C_conf':
        r['part'] = csp[r['group']]
rep['헷갈리는 정상'] = {'종류별 행': dict(conf_counts), '거부': dict(conf_rej), '묶음': len(cg)}

# ---------------------------------------------------------------- 기존 fit 행 정리와 J2 시험 줄 규칙
new = pd.DataFrame(new_rows)
t_sets = ds[ds['set'].str.startswith('T_')]
t_kd = set(kd_of(m, u) for m, u in zip(t_sets['method'], t_sets['uri']))
before = len(new)
new = new[[kd_of(m, u) not in t_kd for m, u in zip(new['method'], new['uri'])]].copy()
rep['새 행 중 T 세트 줄과 같아 뺀 행(J2 규칙)'] = before - len(new)
keep = ~((base['set'] == 'A_pub') & (base['type'] == '명령 주입') & (base['part'] == 'fit'))
art_fit = (base['part'] == 'fit') & (base['set'] == 'A_pub') & base['group'].isin(art_excl)
rep['기존 fit 행 중 Artex 2차 값으로 뺀 행(유형별)'] = dict(collections.Counter(base[art_fit & keep]['type']))
rep['기존 cal 행 중 Artex 2차 값과 같은 행(고정, 빼지 않음)'] = int(((base['part'] == 'cal') & base['group'].isin(art_excl)).sum())
old_keep = base[keep & ~art_fit].copy()
cols = ['set', 'group', 'label', 'type', 'method', 'uri', 'part', 'origin']
allrows = pd.concat([old_keep[cols + ['j2_id']], new[cols]], ignore_index=True)
allrows['kk'] = [kk_of(m, u) for m, u in zip(allrows['method'], allrows['uri'])]

# 데이터 규칙: 학습·보정 행의 kk가 Artex 1·2차 요청 kk와 같으면 뺀다
art_kk_rows = allrows['part'].isin(['fit', 'cal']) & allrows['kk'].isin(artex_kk)
rep['Artex 1·2차 kk와 같아 뺀 학습·보정 행(출처별)'] = dict(collections.Counter(allrows[art_kk_rows]['origin'] + ' ' + allrows[art_kk_rows]['set'] + ' ' + allrows[art_kk_rows]['part']))
allrows = allrows[~art_kk_rows].copy()

# 실제 정상 11/19: 줄(kk)마다 첫 행 1개. j4_final_train.py처럼 fit kk에 이미 있는 줄은 fit에 다시 넣지 않는다(교차 채점 모음에는 235줄 모두 둔다)
real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
if len(real) != 1475:
    stop(2, '11/19 실제 정상 행 수 다름')
rcnt = collections.Counter(kk_of(r['method'], r['uri']) for r in real)
rfirst = {}
for r in real:
    rfirst.setdefault(kk_of(r['method'], r['uri']), r)
fit_kk0 = set(allrows[allrows['part'] == 'fit']['kk'])
rrows = []
for k, r in rfirst.items():
    part = 'pool_only' if k in fit_kk0 else 'fit'
    if k in artex_kk:
        part = 'pool_only'
        rep['11/19 실제 정상 중 Artex kk와 같아 학습에서 뺀 줄'] = rep.get('11/19 실제 정상 중 Artex kk와 같아 학습에서 뺀 줄', 0) + 1
    rrows.append(dict(set='R_1119', group='R_1119|' + j2.normalize(r['uri'], digits=True), label='0', type='정상', method=r['method'],
                      uri=r['uri'], part=part, origin='real_1119', kk=k, rows=rcnt[k]))
if len(rrows) != 235:
    stop(2, '11/19 실제 정상 줄 수 다름')
allrows['rows'] = 1
allrows = pd.concat([allrows, pd.DataFrame(rrows)], ignore_index=True)
real_kk = {r['kk'] for r in rrows if r['part'] == 'fit'}
j3m01_rows = sum(1 for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if J3M01[0] <= float(r['epoch']) <= J3M01[1])
real_dates = dict(collections.Counter(r['date_kst'] for r in real))

# ---------------------------------------------------------------- 학습 전 검사
prot = {'기존 val': set(allrows[allrows['part'] == 'val']['kk']), '새 val': set(allrows[allrows['part'] == 'val_new']['kk']),
        'R_test(11/23)': {kk_of(m, u) for m, u in zip(ds[ds['set'] == 'R_test']['method'], ds[ds['set'] == 'R_test']['uri'])},
        '확인용 수집 368줄(11/25)': {kk_of(r['method'], r['uri']) for r in csv.DictReader(open('data/j4/confirm_20261125/confirm_count_input_V01-V03.csv', newline=''))
                                if r.get('excluded_reason', '') == ''},
        'T 세트': {kk_of(m, u) for m, u in zip(t_sets['method'], t_sets['uri'])}, 'Artex 1·2차': artex_kk}
prot_eval = set().union(*(v for n, v in prot.items() if n != 'Artex 1·2차'))
trn = allrows['part'].isin(['fit', 'cal']) & allrows['kk'].isin(prot_eval)
rep['겹침 처리 선택지별로 빠질 학습·보정 행(출처별)'] = {
    'ga(합성·공개만)': dict(collections.Counter((allrows[trn & (allrows['set'] != 'R_1119')]['origin'] + ' ' + allrows[trn & (allrows['set'] != 'R_1119')]['set'] + ' '
                                               + allrows[trn & (allrows['set'] != 'R_1119')]['part']))),
    'na(모두)': dict(collections.Counter(allrows[trn]['origin'] + ' ' + allrows[trn]['set'] + ' ' + allrows[trn]['part']))}
rep['겹침 처리 선택'] = OPTION
if OPTION == 'ga':
    allrows = allrows[~(trn & (allrows['set'] != 'R_1119'))].copy()
elif OPTION == 'na':
    allrows.loc[trn & (allrows['set'] == 'R_1119'), 'part'] = 'pool_only'
    allrows = allrows[~(trn & (allrows['set'] != 'R_1119'))].copy()
train = allrows[allrows['part'].isin(['fit', 'cal'])]
train_kk_by_src = collections.defaultdict(set)
for o, s, p, k in zip(train['origin'], train['set'], train['part'], train['kk']):
    train_kk_by_src[f'{o} {s} {p}'].add(k)
gate = {}
for pname, pk in prot.items():
    per = {s: len(ks & pk) for s, ks in sorted(train_kk_by_src.items()) if ks & pk}
    gate[f'학습·보정 kk ∩ {pname}'] = {'합(줄)': len(set().union(*train_kk_by_src.values()) & pk), '출처별': per}
conf = allrows[allrows['set'] == 'C_conf']
gate['헷갈리는 정상 중 구분자+명령어 형태'] = {'합(줄)': int(sum(not conf_ok(parse_qsl(u.partition('?')[2], keep_blank_values=True)) for u in conf['uri'])),
                                    '출처별': {}}
gate['J3-M01 구간(11/26 13:38:27~13:51:01) 실제 정상 행'] = {'합(줄)': j3m01_rows, '출처별': {'real_normal_n1 날짜': real_dates}}
feats_ok = not j2.check_feature_names(list(j2.features_B('GET', '/')) + list(j2.features_K('GET', '/')))
gate['금지 특징 이름'] = {'합(줄)': 0 if feats_ok else 1, '출처별': {}}
rep['학습 전 검사'] = gate
rep['분할별 행'] = {f'{s} {p}': int(n) for (s, p), n in allrows.groupby(['set', 'part']).size().items()}
rep['유형·분할별 A_pub 행'] = {f'{t} {p}': int(n) for (t, p), n in allrows[allrows['set'] == 'A_pub'].groupby(['type', 'part']).size().items()}
EXEMPT = {'ga': {'학습·보정 kk ∩ 기존 val', '학습·보정 kk ∩ R_test(11/23)', '학습·보정 kk ∩ 확인용 수집 368줄(11/25)', '학습·보정 kk ∩ T 세트'}}.get(OPTION, set())
for name in EXEMPT:      # ga: 11/19 실제 정상 줄만 남아 있어야 하고(m3_final과 같음) 다른 출처는 0이어야 한다
    gate[name]['11/19 실제 정상 말고 다른 출처'] = sum(v for s, v in gate[name]['출처별'].items() if not s.startswith('real_1119'))
ok = all((v['합(줄)'] == 0) if n not in EXEMPT else (v['11/19 실제 정상 말고 다른 출처'] == 0) for n, v in gate.items())
rep['판정'] = '검사 통과' + (f'(선택 {OPTION}: 11/19 실제 정상 겹침만 허용)' if EXEMPT else '(모두 0)') if ok else '검사 불통과(0 아닌 칸 있음) — dataset 안 씀'
os.makedirs(OUT, mode=0o700, exist_ok=True)
rep_name = f'{OUT}/build_gate_report.json' if OPTION != 'none' else f'{OUT}/build_gate_report_try2.json'
with open(rep_name, 'x', encoding='utf-8') as h:
    h.write(json.dumps(rep, ensure_ascii=False, indent=1) + '\n')
os.chmod(rep_name, 0o400)
if ok and OPTION != 'none':
    allrows['id'] = [f'j7:{i}' for i in range(len(allrows))]
    allrows[['id'] + cols + ['kk', 'rows']].to_csv(f'{OUT}/dataset.csv', index=False)
    os.chmod(f'{OUT}/dataset.csv', 0o400)
print(json.dumps(rep, ensure_ascii=False, indent=1))
sys.exit(0 if ok else 3)
