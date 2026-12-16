#!/usr/bin/env python3
"""J7: 후보 모델 학습, 기준점 결정, 합격 판정(reports/j7/후보모델_합격기준_고정.json 750f0500… 그대로, 겹침 예외는 결정_겹침예외 34c3fe3a).

순서(결과를 보고 바꾸지 않음)
 1. 교차 채점: 11/19 실제 정상 235줄을 숫자 치환 줄(kr) 묶음으로 5묶음(j4_threshold_cv.py와 같은 배정). 묶음마다 fit에서 그 묶음 kr의
    합성 정상(B_syn·C_conf) 행을 빼고 다른 묶음의 실제 정상 줄을 더해 M3 학습, cal 분할로 보정 → 줄마다 OOF 점수 1개.
 2. 최종 후보: fit 전체(+11/19 실제 정상 fit 줄)로 학습, cal로 보정. models/j7/m3_cand.joblib(0400).
 3. 기준점: t1 = OOF 줄 오탐률 1% 이하 가장 낮은 정수. 38이 OOF 1% 이하이고 R_test 297줄 1% 이하이면 38, 아니면 두 조건을 모두
    만족하는 38보다 큰 가장 낮은 정수(60까지). 없으면 C1 불합격.
 4. 합격 C1~C5와 참고 값. m3_final은 j2 특징·models/j4/m3_final.joblib로 같은 행을 다시 채점해 견준다.
출력: reports/j7/train_results.json(집계만, 0400), models/j7/m3_cand.joblib, models/j7/MODELS.sha256. 화면에도 집계만.
실행: systemd-run --user --scope --unit=fe-ml-j7-train -p MemoryMax=900M -p MemorySwapMax=0 nice -n 19 \
      env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv-ml/bin/python -I scripts/j7_train.py
종료 코드 9: 시작 때 MemAvailable < 1,400MB(아무것도 안 함).
"""
import os, sys, time


def mem_available_mb():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return -1


MEM0 = mem_available_mb()
if MEM0 < 1400:
    print(f'멈춤: MemAvailable {MEM0}MB < 1400MB', file=sys.stderr)
    sys.exit(9)

import collections, csv, functools, gc, hashlib, inspect, json, random, re, resource  # noqa: E402
os.chdir(os.path.expanduser('~/fe-ml'))
sys.path.insert(0, 'scripts')
os.umask(0o077)
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import joblib  # noqa: E402
from sklearn.calibration import CalibratedClassifierCV  # noqa: E402
from sklearn.compose import ColumnTransformer  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.feature_selection import SelectKBest, chi2  # noqa: E402
from sklearn.frozen import FrozenEstimator  # noqa: E402
from sklearn.pipeline import Pipeline  # noqa: E402
import j2_common as j2  # noqa: E402
import j7_common as j7  # noqa: E402

STARTED = time.time()
OUT, MODELS = 'reports/j7', 'models/j7'
RES, MODEL_PATH, MODEL_MAN = f'{OUT}/train_results.json', f'{MODELS}/m3_cand.joblib', f'{MODELS}/MODELS.sha256'
for p in (RES, MODEL_PATH, MODEL_MAN):
    if os.path.exists(p):
        sys.exit(f'멈춤: {p} 이미 있음')
sha256 = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
CHECK = {'reports/j7/후보모델_합격기준_고정.json': '750f0500', 'reports/j7/결정_겹침예외_20261201.json': '34c3fe3a',
         'scripts/j7_common.py': '5e536171', 'scripts/j2_common.py': '996f6d8a', 'models/j4/m3_final.joblib': 'db7c8910',
         'scripts/j7_build_data.py': '1d78f7e8'}
for p, pre in CHECK.items():
    if not sha256(p).startswith(pre):
        sys.exit(f'멈춤: sha 다름 {p}')
SEED, K = j2.SEED, 5
MAX_FEATURES, CHI2_K, HGB_ITER = 20000, 500, 200
LOG = []


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:6.1f}s rss_max={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024:.0f}MB {msg}'
    print(line, flush=True)
    LOG.append(line)


def make_m3():
    return Pipeline([('cols', ColumnTransformer([('a', Pipeline([('tfidf', TfidfVectorizer(
        analyzer='char', ngram_range=(1, 4), min_df=2, max_features=MAX_FEATURES, sublinear_tf=True, lowercase=False, dtype=np.float32,
        preprocessor=functools.partial(j7.normalize, digits=False))), ('chi2', SelectKBest(chi2, k=CHI2_K))]), 'uri'),
        ('b', 'passthrough', FEATS)], sparse_threshold=0)),
        ('clf', HistGradientBoostingClassifier(max_iter=HGB_ITER, early_stopping=True, validation_fraction=0.1,
                                               class_weight='balanced', random_state=SEED))])


def norm_params(est):
    out = {}
    for k, v in est.get_params(deep=True).items():
        if isinstance(v, functools.partial):
            v = ('partial', v.func.__name__, tuple(sorted(v.keywords.items())))
        elif hasattr(v, 'get_params'):
            v = type(v).__name__
        out[k] = re.sub(r'<function (\w+) at 0x[0-9a-f]+>', r'<function \1>', repr(v))   # 12/1 팀장 승인: 함수 주소만 빼고 비교
    return out


if inspect.getsource(j7.normalize) != inspect.getsource(j2.normalize):
    sys.exit('멈춤: j7·j2 normalize 소스 다름')


# ------------------------------------------------------------------------------------------------ 데이터
ds = pd.read_csv('data/j7/dataset.csv', dtype=str, keep_default_na=False)
br = json.load(open('data/j4/build_report.json'))
FEATS = br['b_columns'] + br['k_columns']
INPUT = ['uri'] + FEATS
if j7.check_feature_names(FEATS) or list(j7.features_B('GET', '/')) + list(j7.features_K('GET', '/')) != FEATS:
    sys.exit('멈춤: 특징 열 다름')
saved = joblib.load('models/j4/m3.joblib').estimator.estimator
if norm_params(saved) != norm_params(make_m3()):
    sys.exit('멈춤: M3 정의가 models/j4/m3.joblib과 다름')
del saved


def featurize(df, mod):
    f = pd.DataFrame([{**mod.features_B(m, u), **mod.features_K(m, u)} for m, u in zip(df['method'], df['uri'])], index=df.index)
    out = pd.concat([df[['uri']], f[FEATS]], axis=1)
    return out


ds['label'] = ds['label'].astype(int)
ds['rows'] = ds['rows'].astype(int)
ds['kr'] = [m.upper() + ' ' + j2.normalize(u, digits=True) for m, u in zip(ds['method'], ds['uri'])]
X7 = featurize(ds, j7)
fit_m = ds['part'].eq('fit') & ~ds['set'].eq('R_1119')
cal_m = ds['part'].eq('cal')
real = ds[ds['set'] == 'R_1119'].copy()
if len(real) != 235 or real['kr'].nunique() != 187 or real['rows'].sum() != 1475:
    sys.exit('멈춤: 11/19 실제 정상 줄 구성 다름')
log(f'데이터 fit {int(fit_m.sum())} + 실제 정상 fit {int((real["part"] == "fit").sum())}, cal {int(cal_m.sum())}, MemAvailable 시작 {MEM0}MB')


def fit_cal(Xf, yf, Xc, yc, label):
    t0 = time.time()
    m = make_m3()
    m.fit(Xf, yf)
    c = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
    c.fit(Xc, yc)
    log(f'학습 {label} n_fit={len(yf)} n_cal={len(yc)} {time.time() - t0:.1f}s')
    return c


def risk(c, X):
    return np.rint(100 * c.predict_proba(X[INPUT])[:, 1]).astype(int)


# ------------------------------------------------------------------------------------------------ 1. 교차 채점
gsize = real.groupby('kr').size().to_dict()
order = sorted(gsize)
random.Random(SEED).shuffle(order)
fold_of, fold_lines = {}, [0] * K
for g in order:
    k = min(range(K), key=lambda i: (fold_lines[i], i))
    fold_of[g] = k
    fold_lines[k] += gsize[g]
real['fold'] = real['kr'].map(fold_of)
oof = pd.Series(-1, index=real.index)
fold_info = []
for k in range(K):
    held = real[real['fold'] == k]
    other = real[(real['fold'] != k) & (real['part'] == 'fit')]
    held_kr = set(held['kr'])
    fk = fit_m & ~(ds['set'].isin(['B_syn', 'C_conf']) & ds['kr'].isin(held_kr))
    fit_kk = set(ds[fk]['kk'])
    add = other[~other['kk'].isin(fit_kk)]
    Xf = pd.concat([X7[fk][INPUT], X7.loc[add.index][INPUT]], ignore_index=True)
    yf = np.concatenate([ds[fk]['label'].to_numpy(), add['label'].to_numpy()])
    c = fit_cal(Xf, yf, X7[cal_m][INPUT], ds[cal_m]['label'].to_numpy(), f'fold{k}')
    oof.loc[held.index] = risk(c, X7.loc[held.index])
    fold_info.append(dict(fold=k, held_lines=len(held), synthetic_removed=int(fit_m.sum() - fk.sum()), real_added=len(add), n_fit=len(yf)))
    del c
    gc.collect()
if (oof < 0).any():
    sys.exit('멈춤: OOF 빠짐')
n_lines = len(real)
oof_fp = {t: int((oof >= t).sum()) for t in range(20, 81)}
max_fp_235 = int(n_lines // 100)          # 1% 이하(반올림 없음): 235줄이면 2줄
t1 = next((t for t in range(1, 101) if int((oof >= t).sum()) <= max_fp_235), None)

# ------------------------------------------------------------------------------------------------ 2. 최종 후보
real_fit = real[real['part'] == 'fit']
fit_kk = set(ds[fit_m]['kk'])
add = real_fit[~real_fit['kk'].isin(fit_kk)]
Xf = pd.concat([X7[fit_m][INPUT], X7.loc[add.index][INPUT]], ignore_index=True)
yf = np.concatenate([ds[fit_m]['label'].to_numpy(), add['label'].to_numpy()])
cand = fit_cal(Xf, yf, X7[cal_m][INPUT], ds[cal_m]['label'].to_numpy(), 'final')
if norm_params(cand.estimator.estimator) != norm_params(make_m3()):
    sys.exit('멈춤: 최종 모델 정의 다름')
os.makedirs(MODELS, mode=0o700, exist_ok=True)
joblib.dump(cand, MODEL_PATH, compress=3)
os.chmod(MODEL_PATH, 0o400)
with open(MODEL_MAN, 'x') as h:
    h.write(f'{sha256(MODEL_PATH)}  {MODEL_PATH}\n')
os.chmod(MODEL_MAN, 0o400)
log(f'저장 {MODEL_PATH} sha256={sha256(MODEL_PATH)}')
train_kk = fit_kk | set(add['kk'])
m3f = joblib.load('models/j4/m3_final.joblib')


def risk_m3f(df):
    return risk(m3f, featurize(df, j2))


# ------------------------------------------------------------------------------------------------ 3. 기준점
kk_of = lambda m, u: m.upper() + ' ' + j2.normalize(u, digits=False)
src = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
rtest = src[src['set'] == 'R_test'].copy()
rtest['kk'] = [kk_of(m, u) for m, u in zip(rtest['method'], rtest['uri'])]
rt_c = risk(cand, featurize(rtest, j7))
rt_lines = rtest.assign(r=rt_c).groupby('kk')['r'].max()
if len(rtest) != 2010 or len(rt_lines) != 297:
    sys.exit('멈춤: R_test 구성 다름')
rt_fp = {t: int((rt_lines >= t).sum()) for t in range(20, 81)}
max_fp_297 = len(rt_lines) // 100
ok_t = lambda t: oof_fp[t] <= max_fp_235 and rt_fp[t] <= max_fp_297
T = 38 if ok_t(38) else next((t for t in range(39, 61) if ok_t(t)), None)
C1 = T is not None and 30 <= T <= 60
log(f'기준점 t1={t1} 선택={T} C1={C1}')
Tj = T if T is not None else 38

# ------------------------------------------------------------------------------------------------ 4. 합격 판정
res = {}
conf = pd.read_csv('data/j4/confirm_20261125/confirm_count_input_V01-V03.csv', dtype=str, keep_default_na=False)
if 'excluded_reason' in conf.columns:
    conf = conf[conf['excluded_reason'] == '']
conf['kk'] = [kk_of(m, u) for m, u in zip(conf['method'], conf['uri'])]
cf_c = conf.assign(r=risk(cand, featurize(conf, j7))).groupby('kk')['r'].max()
cf_m = conf.assign(r=risk_m3f(conf)).groupby('kk')['r'].max()
if len(conf) != 2729 or len(cf_c) != 368:
    sys.exit('멈춤: 확인용 수집 구성 다름')
unseen = [k for k in cf_c.index if k not in train_kk]
C2 = int((cf_c >= Tj).sum()) <= 3
val = ds[ds['part'] == 'val']
aval, bval = val[val['set'] == 'A_pub'], val[val['set'] == 'B_syn']
if (len(aval), len(bval)) != (952, 1223):
    sys.exit('멈춤: 기존 val 구성 다름')
ra_c, ra_m = risk(cand, X7.loc[aval.index]), risk_m3f(aval)
rb_c, rb_m = risk(cand, X7.loc[bval.index]), risk_m3f(bval)
det_c, det_m = int((ra_c >= Tj).sum()), int((ra_m >= 38).sum())
by_type = {}
for t in sorted(aval['type'].unique()):
    sel = (aval['type'] == t).to_numpy()
    by_type[t] = {'행': int(sel.sum()), 'm3_final@38': int((ra_m[sel] >= 38).sum()), f'후보@{Tj}': int((ra_c[sel] >= Tj).sum())}
C3 = det_c >= 935 and all(v[f'후보@{Tj}'] >= v['m3_final@38'] - 2 for v in by_type.values())
vn = ds[ds['part'] == 'val_new']
cv = vn[vn['set'] == 'C_conf']
rc_c, rc_m = risk(cand, X7.loc[cv.index]), risk_m3f(cv)
C4 = int((rc_c >= Tj).sum()) <= len(cv) // 100
C5 = int((rb_c >= Tj).sum()) <= 8
res['합격'] = {'C1_기준점': {'t1(OOF 1% 가장 낮은 값)': t1, '선택': T, '38 OOF 오탐 줄': oof_fp[38], '38 R_test 오탐 줄': rt_fp[38],
                         '선택값 OOF 오탐 줄': oof_fp.get(Tj), '선택값 R_test 오탐 줄': rt_fp.get(Tj), '상한(235·297줄)': [max_fp_235, max_fp_297], '통과': C1},
             'C2_확인용 368줄': {'후보 오탐 줄': int((cf_c >= Tj).sum()), '상한': 3, '통과': C2,
                             '참고 m3_final@38 오탐 줄': int((cf_m >= 38).sum()),
                             '참고 학습에 없던 줄': len(unseen), '참고 학습에 없던 줄 중 후보 오탐': int((cf_c[unseen] >= Tj).sum()),
                             '참고 학습에 없던 줄 중 m3_final 오탐': int((cf_m[unseen] >= 38).sum())},
             'C3_기존 val A_pub 952': {'후보 탐지 행': det_c, '하한': 935, 'm3_final@38 탐지 행': det_m, '유형별': by_type, '통과': C3},
             'C4_헷갈리는 정상 새 val': {'행': len(cv), '후보 오탐 행': int((rc_c >= Tj).sum()), '상한': len(cv) // 100,
                                 '참고 m3_final@38 오탐 행': int((rc_m >= 38).sum()), '통과': C4},
             'C5_기존 val B_syn 1223': {'후보 오탐 행': int((rb_c >= Tj).sum()), '상한': 8, 'm3_final@38 오탐 행': int((rb_m >= 38).sum()), '통과': C5}}
res['판정'] = '합격' if all([C1, C2, C3, C4, C5]) else '불합격'

# 참고(판정에 안 씀)
av = vn[vn['set'] == 'A_pub']
ra_vn_c, ra_vn_m = risk(cand, X7.loc[av.index]), risk_m3f(av)
plen = av['group'].str.split('|', n=1).str[1].str.len()
short = (plen <= 10).to_numpy()
ref = {'새 val 명령 주입': {'행': len(av), f'후보@{Tj}': int((ra_vn_c >= Tj).sum()), 'm3_final@38': int((ra_vn_m >= 38).sum())},
       '새 val 명령 주입 중 페이로드 10자 이하': {'행': int(short.sum()), f'후보@{Tj}': int((ra_vn_c[short] >= Tj).sum()),
                                     'm3_final@38': int((ra_vn_m[short] >= 38).sum())},
       '새 val 명령 주입(PATT 출처)': {'행': int((av['origin'] == 'j7_cmd_patt').sum()),
                                 f'후보@{Tj}': int((ra_vn_c[(av['origin'] == 'j7_cmd_patt').to_numpy()] >= Tj).sum()),
                                 'm3_final@38': int((ra_vn_m[(av['origin'] == 'j7_cmd_patt').to_numpy()] >= 38).sum())},
       '기존 val SSRF': by_type.get('SSRF'),
       '후보 기준점별(OOF 오탐 줄 / R_test 오탐 줄 / val A_pub 탐지 / val B_syn 오탐)': {
           str(t): [int((oof >= t).sum()), int((rt_lines >= t).sum()), int((ra_c >= t).sum()), int((rb_c >= t).sum())]
           for t in sorted({t1 or 38, 30, 38, Tj})},
       'E2(처음 보는 유형 재현율)': '계산 안 함(시간, 고정 기준에 적음)'}
res['참고'] = ref
res['교차 채점'] = {'묶음 줄 수': fold_lines, '묶음 정보': fold_info, 'OOF 기준점별 오탐 줄(20~80)': oof_fp}
res['모델'] = {'경로': MODEL_PATH, 'sha256': sha256(MODEL_PATH), 'fit 행': len(yf), '그중 실제 정상 줄': len(add), 'cal 행': int(cal_m.sum()),
             '학습 kk 수': len(train_kk), '특징 코드': 'scripts/j7_common.py 5e536171…', '기준점': T}
res['실행'] = {'MemAvailable 시작 MB': MEM0, '최대 RSS MB': round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
             '초': round(time.time() - STARTED, 1), '기록': LOG}
try:
    cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
    res['실행']['cgroup'] = {n: open(f'/sys/fs/cgroup{cg}/{n}').read().strip() for n in ('memory.peak', 'memory.max', 'memory.swap.max')}
except OSError:
    pass
with open(RES, 'x', encoding='utf-8') as h:
    h.write(json.dumps(res, ensure_ascii=False, indent=1) + '\n')
os.chmod(RES, 0o400)
print(json.dumps({k: res[k] for k in ('합격', '판정', '참고', '모델')}, ensure_ascii=False, indent=1))
