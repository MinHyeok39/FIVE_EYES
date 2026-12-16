#!/usr/bin/env python3
"""J4 확인용 수집 채점 전용 스크립트(2026-11-24 팀장 승인, 수집 전 고정).

판정 기준: reports/j4/확인수집_판정기준.json(sha256 고정). 11/23 시험 평가(reports/j4/j4_final_test.py)와 같은 것을 쓴다.
  특징 코드  : scripts/j2_common.py의 normalize, features_B, features_K(import해서 그대로)
  특징 열    : data/j4/build_report.json의 b_columns + k_columns, 모델 입력 = ['uri'] + B + K(j4_final_test.py MODEL_INPUT)
  계산식     : risk = np.rint(100 * model.predict_proba(X)[:, 1]).astype(int), 경보 = risk >= 기준점(38)
  줄 키      : kk = METHOD + ' ' + normalize(uri, digits=False). 줄에 속한 행 중 하나라도 경보면 그 줄은 38점 이상인 줄
  학습 줄    : train_kk = J2 fit 분할 kk ∪ 11/19 실제 정상 1·2차 235줄(j4_final_test.py와 같은 방식), 6,746개
판정 수치(기준점 38, 1 %, 300, 150, kk 6,746)는 판정기준 json에서 읽는다.

단계
  count --input CSV : 행 수, 고유 줄 수, 학습에 없던 줄 수만 센다. 모델을 읽지 않고 위험도를 계산하지 않는다.
  score --input CSV : count를 다시 한다. 최소 표본(고유 줄 300, 학습에 없던 줄 150)을 채우지 못하면 위험도를 계산하지 않고
                      멈춘다(exit 4). 채우면 채점, 판정, 참고 지표를 낸다.
  repro             : 재현 검사. 11/23 시험 정상(R_test 2,010행)에 count와 score 계산을 그대로 적용한다. 기대값은 297줄,
                      학습에 없던 줄 151줄(218행), 행별 위험도 2,010/2,010 일치, 38점 이상 0줄이다. 판정은 하지 않는다.
입력 CSV: method, uri 열이 꼭 있어야 한다. run 열이 있으면 묶음별로도 센다. excluded_reason 열이 있으면 값이 빈 행만 쓴다
  (j4_build_data.py, j4_final_test.py의 실제 정상 행 선택과 같다). 특징에는 method, uri만 쓴다.
  데이터 조건(출발지, UA, 구간)은 추출 단계에서 맞춘다. 이 스크립트는 확인하지 않는다.
출력: 표준 출력(JSON). --out-json, --out-rows를 주면 새 파일로만 쓴다(이미 있으면 거부). repro는 파일을 쓰지 않는다.
시작 검사(입력 데이터를 읽기 전, 하나라도 다르면 exit 2):
  판정기준 json sha256, 모델·특징 코드·채점 스크립트 sha256(판정기준 json 값), 관련 MANIFEST,
  Python·scikit-learn 버전(11/23 시험 실행 환경), 특징 열, train_kk 6,746개.
Exit 9: MemAvailable < 1,400 MB at start. Exit 3: repro mismatch. Exit 5: input file problem.
Run: systemd-run --user --scope -p MemoryMax=900M -p MemorySwapMax=0 nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
       .venv-ml/bin/python -I -B reports/j4/j4_confirm_score.py {count|score} --input CSV [--out-json F] [--out-rows F]
     ... .venv-ml/bin/python -I -B reports/j4/j4_confirm_score.py repro
"""
import os, sys, time


def mem_available_mb():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return -1


MEM0 = mem_available_mb()
if MEM0 < 1400:
    print(f'STOP: MemAvailable {MEM0} MB < 1400 MB at start; nothing run', file=sys.stderr)
    sys.exit(9)

import argparse, csv, hashlib, json, platform, re, resource
from fractions import Fraction
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import joblib, sklearn
from sklearn.model_selection import StratifiedGroupKFold
from j2_common import SEED, FORBIDDEN, normalize, features_B, features_K, check_feature_names

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
STARTED = time.time()

CRITERIA = 'reports/j4/확인수집_판정기준.json'
CRITERIA_SHA256 = '4dff5497e7be4c6f1ebed81b234ba3e83c92326ed62498db32dd8a1decea8e06'
MANIFESTS = ['reports/j4/확인수집_판정기준.sha256', 'reports/j4/MANIFEST_features.sha256', 'models/j4/MODELS_final.sha256',
             'reports/j4/MANIFEST_final_test.sha256', 'data/j4/MANIFEST_build.sha256', 'data/j4/MANIFEST.sha256']
CHECKED_PATHS = {'models/j4/m3_final.joblib', 'scripts/j2_common.py', 'scripts/j4_build_data.py', 'reports/j4/j4_final_test.py'}
ENV_EXPECTED = {'python': '3.14.4', 'sklearn': '1.9.1'}
REPRO_EXPECTED = dict(rows=2010, lines=297, unseen_lines=151, unseen_rows=218, risk_equal=2010, alert_lines=0)
REF_LOW = 30


def log(msg):
    rss = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    print(f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:6.1f}s rss_max={rss}MB {msg}', file=sys.stderr, flush=True)


def stop(code, msg):
    log(f'STOP(exit {code}): {msg}')
    sys.exit(code)


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def check_manifest(man):
    n = 0
    for line in open(man, encoding='utf-8'):
        digest, path = line.split(maxsplit=1)
        if sha256(path.strip()) != digest:
            stop(2, f'hash mismatch {path.strip()} ({man})')
        n += 1
    return n


def kk_of(method, uri):
    return method.upper() + ' ' + normalize(uri, digits=False)


# ------------------------------------------------------------------------------------------------ start checks (before any input data)
def start_checks():
    if sha256(CRITERIA) != CRITERIA_SHA256:
        stop(2, f'{CRITERIA} sha256 differs from {CRITERIA_SHA256}')
    manifests = {m: f'{check_manifest(m)} OK' for m in MANIFESTS}
    C = json.load(open(CRITERIA, encoding='utf-8'))
    files = [(C['모델']['경로'], C['모델']['sha256']), (C['채점']['채점_스크립트']['경로'], C['채점']['채점_스크립트']['sha256'])]
    files += [(x['경로'], x['sha256']) for x in C['채점']['특징_코드']]
    if {p for p, _ in files} != CHECKED_PATHS:
        stop(2, f'criteria file list differs: {sorted(p for p, _ in files)}')
    hashes = {}
    for p, h in files:
        if sha256(p) != h:
            stop(2, f'sha256 mismatch {p} (criteria json {h})')
        hashes[p] = h
    meta = json.load(open('reports/j4/final_test_results.json', encoding='utf-8'))['meta']
    env = {'python': platform.python_version(), 'sklearn': sklearn.__version__}
    if {'python': meta['python'], 'sklearn': meta['sklearn']} != ENV_EXPECTED or env != ENV_EXPECTED:
        stop(2, f'environment differs: now {env}, 11/23 test {meta["python"]}/{meta["sklearn"]}, expected {ENV_EXPECTED}')
    # decision numbers, read from the criteria json (stored as text there: exact patterns, anything else stops)
    T = C['모델']['기준점']
    m1 = re.search(r'고유 요청줄 중 (\d+)점 이상인 줄의 비율이 (\d+)% 이하', C['합격_기준']['원문'])
    m2 = re.search(r'반올림 없이 (0\.\d+) 이하이면 합격', C['합격_기준']['계산'])
    m3 = re.fullmatch(r'고유 줄 (\d+) 이상', C['최소_표본']['원문'][0])
    m4 = re.fullmatch(r'그중 학습에 없던 줄 (\d+) 이상', C['최소_표본']['원문'][1])
    if not (isinstance(T, int) and T == 38 and m1 and m2 and m3 and m4):
        stop(2, 'decision numbers not found in criteria json')
    rate = Fraction(m2.group(1))
    if int(m1.group(1)) != T or Fraction(int(m1.group(2)), 100) != rate:
        stop(2, f'criteria text disagrees: {m1.group(0)} / {m2.group(0)} / threshold {T}')
    if not any(f'{REF_LOW}~{T - 1}점 줄 수' in s for s in C['참고_지표(판정에_쓰지_않음)']):
        stop(2, f'reference metric {REF_LOW}~{T - 1} not in criteria json')
    num = dict(threshold=T, max_line_rate=str(rate), min_lines=int(m3.group(1)), min_unseen_lines=int(m4.group(1)),
               train_kk=int(C['학습에_없던_줄_정의']['kk_개수']))
    # feature columns and model input, as in build_report.json / j4_final_test.py
    br = json.load(open('data/j4/build_report.json', encoding='utf-8'))
    feats = br['b_columns'] + br['k_columns']
    if list(features_B('GET', '/')) != br['b_columns'] or list(features_K('GET', '/')) != br['k_columns']:
        stop(2, 'feature functions do not give build_report.json columns')
    model_input = ['uri'] + feats
    if check_feature_names(feats) or [c for c in model_input if c.lower() in FORBIDDEN]:
        stop(2, 'forbidden feature name')
    return C, num, feats, model_input, dict(manifests=manifests, sha256=hashes, criteria_sha256=CRITERIA_SHA256, env=env)


def build_train_kk(ds, expected_n):
    """Same as reports/j4/j4_final_test.py: J2 fit split (A_pub + B_syn, J2 order, SEED split) + 11/19 real lines runs 1-2."""
    tr = ds[ds['set'].isin(['A_pub', 'B_syn'])].copy()
    tr['j2_id'] = tr['src'].str[3:].astype(int)
    tr = tr.sort_values('j2_id').reset_index(drop=True)
    y_tr = tr['label'].astype(int).to_numpy()
    outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(tr)), y_tr, tr['group'].to_numpy()))
    val_i, cal_i = outer[0][1], outer[1][1]
    fit_i = np.setdiff1d(np.arange(len(tr)), np.concatenate([val_i, cal_i]))
    if (len(fit_i), len(cal_i), len(val_i)) != (6525, 2175, 2175):
        stop(2, f'J2 split sizes differ: {(len(fit_i), len(cal_i), len(val_i))}')
    real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
    r19_lines = {kk_of(r['method'], r['uri']) for r in real}
    if (len(real), len(r19_lines)) != (1475, 235):
        stop(2, f'11/19 real rows/lines differ: {(len(real), len(r19_lines))}')
    train_kk = {kk_of(m, u) for m, u in zip(tr['method'].iloc[fit_i], tr['uri'].iloc[fit_i])} | r19_lines
    if len(train_kk) != expected_n:
        stop(2, f'train_kk {len(train_kk)} != {expected_n}')
    return train_kk


def load_input(path):
    if not os.path.isfile(path):
        stop(5, f'no input file {path}')
    d = pd.read_csv(path, dtype=str, keep_default_na=False)
    if not {'method', 'uri'} <= set(d.columns):
        stop(5, f'input needs method and uri columns, has {list(d.columns)}')
    excluded = 0
    if 'excluded_reason' in d.columns:
        excluded = int((d['excluded_reason'] != '').sum())
        d = d[d['excluded_reason'] == '']
    d = d.reset_index(drop=True)
    if d.empty or (d['method'] == '').any() or (d['uri'] == '').any():
        stop(5, 'input has no rows or empty method/uri')
    return d, dict(path=path, sha256=sha256(path), rows_in_file=len(d) + excluded, rows_excluded=excluded, rows_used=len(d))


# ------------------------------------------------------------------------------------------------ count (no model, no risk)
def add_keys(d, train_kk):
    d['kk'] = [kk_of(m, u) for m, u in zip(d['method'], d['uri'])]
    d['in_final_train'] = d['kk'].isin(train_kk).astype(int)


def count_block(g):
    un = g[g['in_final_train'] == 0]
    return dict(rows=len(g), lines=int(g['kk'].nunique()), unseen_lines=int(un['kk'].nunique()), unseen_rows=len(un))


def count(d):
    out = {'전체': count_block(d)}
    if 'run' in d.columns:
        for r, g in d.groupby('run'):
            out[f'묶음 {r}'] = count_block(g)
    return out


def sample_ok(c, num):
    return c['lines'] >= num['min_lines'] and c['unseen_lines'] >= num['min_unseen_lines']


# ------------------------------------------------------------------------------------------------ score
def featurize(d, feats, model_input):
    rows = []
    for m, u in zip(d['method'], d['uri']):
        f = features_B(m, u)
        f.update(features_K(m, u))
        if list(f) != feats:
            stop(2, 'feature keys differ from build_report.json columns')
        rows.append(f)
    X = pd.DataFrame(rows, columns=feats)
    X.insert(0, 'uri', d['uri'].to_numpy())
    return X[model_input]


def risk(model, X):
    return np.rint(100 * model.predict_proba(X)[:, 1]).astype(int)


def score_block(g, T):
    la = g.groupby('kk')['alert'].max()
    lmax = g.groupby('kk')['risk'].max()
    n_rows, n_lines, a_rows, a_lines = len(g), len(la), int(g['alert'].sum()), int(la.sum())
    return dict(rows=n_rows, lines=n_lines, alert_lines=a_lines, line_rate=a_lines / n_lines if n_lines else None,
                alert_rows=a_rows, row_rate=a_rows / n_rows if n_rows else None, per_10k=round(a_rows / n_rows * 10000, 1) if n_rows else None,
                upper95_line_if_zero=3 / n_lines if n_lines and a_lines == 0 else None, upper95_row_if_zero=3 / n_rows if n_rows and a_rows == 0 else None,
                lines_ref_band=int(((lmax >= REF_LOW) & (lmax <= T - 1)).sum()), ref_band=f'{REF_LOW}~{T - 1}', risk_max=int(g['risk'].max()) if n_rows else None)


def scored_lines(d):
    out = []
    for k, g in d[d['risk'] >= REF_LOW].groupby('kk'):
        full = d[d['kk'] == k]
        out.append(dict(kk=k, decoded=normalize(full['uri'].iloc[0]), rows=len(full), alert_rows=int(full['alert'].sum()),
                        risk_min=int(full['risk'].min()), risk_max=int(full['risk'].max()), in_final_train=int(full['in_final_train'].iloc[0]),
                        runs=' '.join(sorted(set(full['run']))) if 'run' in full.columns else ''))
    return sorted(out, key=lambda r: -r['risk_max'])


def score(d, model, feats, model_input, T):
    d['risk'] = risk(model, featurize(d, feats, model_input))
    d['alert'] = (d['risk'] >= T).astype(int)
    res = {'전체': score_block(d, T), '학습에 없던 줄': score_block(d[d['in_final_train'] == 0], T),
           '학습에 있던 줄': score_block(d[d['in_final_train'] == 1], T)}
    if 'run' in d.columns:
        for r, g in d.groupby('run'):
            res[f'묶음 {r}'] = score_block(g, T)
    return res


def meta():
    cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
    info = {}
    for n in ('memory.peak', 'memory.max', 'memory.events'):
        try:
            info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
        except OSError as e:
            info[n] = f'unreadable: {e.__class__.__name__}'
    ev = dict(l.split() for l in info.get('memory.events', '').splitlines() if len(l.split()) == 2)
    return dict(python=platform.python_version(), sklearn=sklearn.__version__, numpy=np.__version__, pandas=pd.__version__, seed=SEED,
                script_sha256=sha256(os.path.abspath(__file__)), mem_available_start_mb=MEM0, mem_available_end_mb=mem_available_mb(),
                seconds=round(time.time() - STARTED, 1), peak_rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
                cgroup=cg, cgroup_info=info, oom_kill=ev.get('oom_kill'), finished_kst=time.strftime('%Y-%m-%d %H:%M:%S'))


def write_outputs(args, result, d, cols):
    for p in (args.out_json, args.out_rows):
        if p and os.path.exists(p):
            stop(5, f'refused: {p} exists')
    if args.out_rows:
        d[[c for c in cols if c in d.columns]].to_csv(args.out_rows, index=False)
        result['out_rows'] = dict(path=args.out_rows, sha256=sha256(args.out_rows))
    if args.out_json:
        with open(args.out_json, 'x', encoding='utf-8') as h:
            json.dump(result, h, ensure_ascii=False, indent=1)


# ------------------------------------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='stage', required=True)
    for s in ('count', 'score'):
        p = sub.add_parser(s)
        p.add_argument('--input', required=True)
        p.add_argument('--out-json')
        p.add_argument('--out-rows')
    sub.add_parser('repro')
    args = ap.parse_args()

    C, num, feats, model_input, checks = start_checks()
    log(f'start checks ok: {num}')
    ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
    train_kk = build_train_kk(ds, num['train_kk'])
    log(f'train_kk {len(train_kk)}')
    T = num['threshold']
    id_cols = ['id', 'row_id', 'run']

    if args.stage == 'repro':
        d = ds.loc[ds['set'] == 'R_test', ['id', 'method', 'uri', 'run', 'kk']].rename(columns={'kk': 'kk_stored'}).reset_index(drop=True)
        fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
        del ds
        add_keys(d, train_kk)
        cnt = count(d)
        kk_same = int((d['kk'] == d['kk_stored']).sum())
        rec = json.load(open('reports/j4/final_test_results.json', encoding='utf-8'))['r_test']
        rec_cnt = dict(rows=rec['전체']['rows'], lines=rec['전체']['lines'], unseen_lines=rec['최종 모델 학습에 없던 줄']['lines'],
                       unseen_rows=rec['최종 모델 학습에 없던 줄']['rows'])
        model = joblib.load(C['모델']['경로'])
        X = featurize(d, feats, model_input)
        ref_f = d[['id']].merge(fb, on='id', how='left', validate='1:1')
        feat_equal = int((X[feats].to_numpy() == ref_f[feats].to_numpy()).all(axis=1).sum())
        d['risk'] = risk(model, X)
        d['alert'] = (d['risk'] >= T).astype(int)
        old = pd.read_csv('reports/j4/final_test_risks.csv', dtype={'id': str})
        old = old.loc[old['set'] == 'R_test', ['id', 'risk_N']]
        cmp_ = d[['id', 'risk']].merge(old, on='id', how='left', validate='1:1')
        risk_equal = int((cmp_['risk'] == cmp_['risk_N']).sum())
        sc = score_block(d, T)
        got = dict(rows=cnt['전체']['rows'], lines=cnt['전체']['lines'], unseen_lines=cnt['전체']['unseen_lines'],
                   unseen_rows=cnt['전체']['unseen_rows'], risk_equal=risk_equal, alert_lines=sc['alert_lines'])
        ok = got == REPRO_EXPECTED and {k: got[k] for k in rec_cnt} == rec_cnt and kk_same == len(d)
        result = dict(stage='repro', note='11/23 시험 정상(R_test). 이미 결과를 본 자료라 재현 확인에만 쓴다. 판정하지 않는다',
                      expected=REPRO_EXPECTED, recorded_11_23=rec_cnt, got=got, ok=ok,
                      info=dict(kk_equal_to_dataset=f'{kk_same}/{len(d)}', features_equal_to_features_BK=f'{feat_equal}/{len(d)}',
                                count=cnt, score=sc, by_run={f'묶음 {r}': score_block(g, T) for r, g in d.groupby('run')},
                                lines_ref_band_or_above=scored_lines(d)),
                      numbers=num, checks=checks, meta=meta())
        print(json.dumps(result, ensure_ascii=False, indent=1))
        log(f'repro ok={ok} got={got}')
        sys.exit(0 if ok else 3)

    del ds
    d, inp = load_input(args.input)
    add_keys(d, train_kk)
    cnt = count(d)
    enough = sample_ok(cnt['전체'], num)
    result = dict(stage=args.stage, input=inp, count=cnt,
                  sample=dict(min_lines=num['min_lines'], min_unseen_lines=num['min_unseen_lines'], ok=enough), numbers=num, checks=checks)
    if args.stage == 'count':
        result['meta'] = meta()
        write_outputs(args, result, d, id_cols + ['method', 'uri', 'kk', 'in_final_train'])
        print(json.dumps(result, ensure_ascii=False, indent=1))
        log(f'count done sample_ok={enough} {cnt["전체"]}')
        return
    if not enough:
        result['meta'] = meta()
        print(json.dumps(result, ensure_ascii=False, indent=1))
        stop(4, f'minimum sample not met {cnt["전체"]}; no risk computed (criteria json 최소_표본)')
    model = joblib.load(C['모델']['경로'])
    res = score(d, model, feats, model_input, T)
    tot = res['전체']
    passed = Fraction(tot['alert_lines'], tot['lines']) <= Fraction(num['max_line_rate'])
    result['decision'] = dict(alert_lines=tot['alert_lines'], lines=tot['lines'], line_rate=tot['line_rate'], max_line_rate=num['max_line_rate'],
                              passed=bool(passed),
                              result='합격: 38 최종 확정(비로그인 정상 기준)' if passed else
                              '불합격: 최종 확정 보류·원인 분석(이 데이터로 기준점·모델·특징·규칙을 바꾸지 않는다)')
    result['reference'] = dict(note='판정에 쓰지 않음. 같은 구간 IDS 경보 수는 이 스크립트 밖에서 센다', blocks=res, lines_ref_band_or_above=scored_lines(d))
    result['meta'] = meta()
    write_outputs(args, result, d, id_cols + ['method', 'uri', 'kk', 'in_final_train', 'risk', 'alert'])
    print(json.dumps(result, ensure_ascii=False, indent=1))
    log(f'score done passed={passed} {tot["alert_lines"]}/{tot["lines"]}')


if __name__ == '__main__':
    main()
