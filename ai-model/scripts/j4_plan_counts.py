#!/usr/bin/env python3
"""J4-2: counts for the training/test composition proposal. Data only: no model is loaded or run.

Inputs : data/j2/dataset.csv, data/j1/hardneg_review.csv, data/j4/real_normal_n1.csv (all read-only)
Output : reports/j4/plan_counts.json
Keys   : kk = j2 line_key digits kept, kr = digits replaced (METHOD + ' ' + normalize(uri)); template = J1 template().
"""
import collections, csv, json, math, os, random, sys
from urllib.parse import unquote
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
from j2_common import SEED, normalize

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
os.makedirs('reports/j4', mode=0o700, exist_ok=True)
import re


def template(path):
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


def kk(r):
    return r['method'].upper() + ' ' + normalize(r['uri'], digits=False)


def kr(r):
    return r['method'].upper() + ' ' + normalize(r['uri'], digits=True)


def tpl(r):
    return r['method'].upper() + ' ' + template(unquote(r['uri'].split('?', 1)[0]))


# ---------------------------------------------------------------- sets
ds = list(csv.DictReader(open('data/j2/dataset.csv')))
verdict = {r['형태 ID']: r['판정(정상/정상 아님/보류)'] for r in csv.DictReader(open('data/j1/hardneg_review.csv', encoding='utf-8-sig'))}
S = collections.defaultdict(list)
for r in ds:
    name = r['set']
    if name == 'T_hardneg_cand':
        name = {'정상': 'T_hardneg', '보류': 'T_hardneg_hold'}[verdict[r['group']]]
    if name == 'T_browser' and r['id'] == '184':   # reclassified 2026-11-10: SQLi probe from the admin PC, not normal
        name = 'T_browser_excluded_id184'
    S[name].append(r)
real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv')) if r['excluded_reason'] == '']
assert len(real) == 3485
S['R19'] = [r for r in real if r['date_kst'] == '2026-11-19']
S['R23'] = [r for r in real if r['date_kst'] == '2026-11-23']
for run in '1234':
    S[f'run{run}'] = [r for r in real if r['run'] == run]
assert [len(S[k]) for k in ('T_artex', 'T_browser', 'T_hardneg', 'T_hardneg_hold', 'R19', 'R23')] == [498, 88, 107, 14, 1475, 2010]
out = {}


def summary(rows):
    return dict(rows=len(rows), unique_raw=len({(r['method'], r['uri']) for r in rows}), unique_kk=len({kk(r) for r in rows}),
                unique_kr=len({kr(r) for r in rows}), templates=len({tpl(r) for r in rows}),
                rows_with_single_quote=sum("'" in normalize(r['uri']) for r in rows))


ORDER = ['A_pub', 'B_syn', 'R19', 'R23', 'run1', 'run2', 'run3', 'run4', 'T_artex', 'T_browser', 'T_hardneg', 'T_hardneg_hold',
         'T_artex_ref', 'T_browser_ref', 'T_browser_excluded_id184']
out['summary'] = {k: summary(S[k]) for k in ORDER}
out['summary']['T_artex']['shapes'] = len({r['group'] for r in S['T_artex']})
out['summary']['T_hardneg']['shapes'] = len({r['group'] for r in S['T_hardneg']})
out['summary']['T_hardneg_hold']['shapes'] = len({r['group'] for r in S['T_hardneg_hold']})


def keys(rows, f):
    return {f(r) for r in rows}


def overlap(target, source_rows):
    """rows (and unique keys) of target whose key appears in source_rows, both keys"""
    res = {}
    for name, f in (('kk', kk), ('kr', kr)):
        ks = keys(source_rows, f)
        hit = [r for r in S[target] if f(r) in ks] if isinstance(target, str) else [r for r in target if f(r) in ks]
        res[name] = dict(rows=len(hit), unique=len(keys(hit, f)))
    return res


# ---------------------------------------------------------------- overlaps (row set <- source set)
SOURCES = ['A_pub', 'B_syn', 'R19', 'run1', 'run2', 'R23']
TARGETS = ['T_artex', 'T_hardneg', 'T_hardneg_hold', 'T_artex_ref', 'T_browser', 'T_browser_ref', 'R23', 'R19', 'run2', 'B_syn', 'A_pub']
out['overlap'] = {f'{t} <- {s}': overlap(t, S[s]) for t in TARGETS for s in SOURCES if t != s}

# ---------------------------------------------------------------- templates: real vs B_syn
t_real, t_bsyn = keys(real, tpl), keys(S['B_syn'], tpl)
t19, t23 = keys(S['R19'], tpl), keys(S['R23'], tpl)
out['templates'] = dict(real=len(t_real), b_syn=len(t_bsyn), both=len(t_real & t_bsyn), real_only=sorted(t_real - t_bsyn),
                        b_syn_only_count=len(t_bsyn - t_real), b_syn_only_sample=sorted(t_bsyn - t_real)[:40],
                        r23_not_in_r19=sorted(t23 - t19), r19_not_in_r23=sorted(t19 - t23))
bs_kk = collections.Counter(tpl(r) for r in S['B_syn'])
out['templates']['b_syn_rows_on_real_templates'] = sum(n for t, n in bs_kk.items() if t in t_real)
out['templates']['b_syn_rows_on_b_syn_only_templates'] = sum(n for t, n in bs_kk.items() if t not in t_real)

# ---------------------------------------------------------------- threshold-set options for R19
TARGETS_FPR = (0.005, 0.01, 0.02)


def thr_stats(train_rows, thr_rows):
    c = collections.Counter(kk(r) for r in thr_rows)
    top_line, top_n = c.most_common(1)[0]
    trk, trr = keys(train_rows, kk), keys(train_rows, kr)
    train_t, thr_t = keys(train_rows, tpl), keys(thr_rows, tpl)
    bsyn_kk = keys(S['B_syn'], kk)
    return dict(
        train=summary(train_rows), threshold=summary(thr_rows),
        threshold_rows_seen_in_train_part_kk=sum(kk(r) in trk for r in thr_rows),
        threshold_rows_seen_in_train_part_kr=sum(kr(r) in trr for r in thr_rows),
        threshold_rows_seen_in_b_syn_kk=sum(kk(r) in bsyn_kk for r in thr_rows),
        threshold_allowed_fp_rows={f'{t:.1%}': math.floor(t * len(thr_rows) + 1e-9) for t in TARGETS_FPR},
        threshold_top_line=dict(line=top_line, rows=top_n, share=round(top_n / len(thr_rows), 4)),
        threshold_lines_over_1pct=sum(n / len(thr_rows) > 0.01 for n in c.values()),
        templates_only_in_threshold=sorted(thr_t - train_t), templates_only_in_train=sorted(train_t - thr_t),
        search_php_rows=dict(train=sum(tpl(r) == 'GET /search.php' for r in train_rows), threshold=sum(tpl(r) == 'GET /search.php' for r in thr_rows)),
        single_quote_rows=dict(train=sum("'" in normalize(r['uri']) for r in train_rows), threshold=sum("'" in normalize(r['uri']) for r in thr_rows)))


opts = {}
# (가) group split by digit-replaced request line: shuffled groups (seed SEED) taken until >= 50% of R19 rows
groups = collections.defaultdict(list)
for r in S['R19']:
    groups[kr(r)].append(r)
order = sorted(groups)
random.Random(SEED).shuffle(order)
thr_g, acc = set(), 0
for g in order:
    if acc >= 0.5 * len(S['R19']):
        break
    thr_g.add(g)
    acc += len(groups[g])
ga_train = [r for r in S['R19'] if kr(r) not in thr_g]
ga_thr = [r for r in S['R19'] if kr(r) in thr_g]
opts['ga_line_group'] = dict(rule='숫자 치환 요청줄 단위 그룹. 그룹 순서를 SEED(20261110)로 섞고 11/19 행의 50%에 닿을 때까지 기준점용으로 뗀다',
                             threshold_groups=len(thr_g), all_groups=len(groups), **thr_stats(ga_train, ga_thr))
# seed sensitivity of (가): rows share and templates lost for 5 other seeds (count only)
sens = []
for sd in range(SEED + 1, SEED + 6):
    o = sorted(groups)
    random.Random(sd).shuffle(o)
    tg, a = set(), 0
    for g in o:
        if a >= 0.5 * len(S['R19']):
            break
        tg.add(g)
        a += len(groups[g])
    tr = [r for r in S['R19'] if kr(r) not in tg]
    th = [r for r in S['R19'] if kr(r) in tg]
    sens.append(dict(seed=sd, train_rows=len(tr), threshold_rows=len(th), train_kk=len(keys(tr, kk)), threshold_kk=len(keys(th, kk)),
                     templates_only_in_threshold=len(keys(th, tpl) - keys(tr, tpl)),
                     top_line_share=round(collections.Counter(kk(r) for r in th).most_common(1)[0][1] / len(th), 4)))
opts['ga_line_group']['seed_sensitivity'] = sens
# (나) run split: run1 -> training, run2 -> threshold
opts['na_run_split'] = dict(rule='1차는 학습, 2차는 기준점', **thr_stats(S['run1'], S['run2']))
# (다) run-wise cross-fitting: final model on all R19; threshold from out-of-fold scores (run1-model scores run2, run2-model scores run1)
opts['da_run_crossfit'] = dict(rule='최종 모델은 11/19 전체로 학습. 기준점은 실행 묶음 교차 점수(1차로 학습한 모델이 2차를, 2차로 학습한 모델이 1차를 채점)로 계산',
                               train=summary(S['R19']), threshold=summary(S['R19']),
                               threshold_allowed_fp_rows={f'{t:.1%}': math.floor(t * len(S['R19']) + 1e-9) for t in TARGETS_FPR},
                               run1_rows_seen_in_run2_kk=sum(kk(r) in keys(S['run2'], kk) for r in S['run1']),
                               run2_rows_seen_in_run1_kk=sum(kk(r) in keys(S['run1'], kk) for r in S['run2']),
                               extra_fits_per_model=2)
out['threshold_options'] = opts

# ---------------------------------------------------------------- repetition handling and share of real normal in benign training
bsyn_kk = keys(S['B_syn'], kk)


def benign_share(real_train):
    rows = len(real_train)
    uniq = len(keys(real_train, kk))
    rt = keys(real_train, kk)
    bsyn_dup = sum(kk(r) in rt for r in S['B_syn'])
    bsyn_dedup = len(S['B_syn']) - bsyn_dup
    real_new_vs_bsyn = len(rt - bsyn_kk)
    return dict(
        a_rows_as_is=dict(real=rows, b_syn=len(S['B_syn']), share=round(rows / (rows + len(S['B_syn'])), 4)),
        b_dedup_by_line=dict(real=uniq, b_syn=len(S['B_syn']), share=round(uniq / (uniq + len(S['B_syn'])), 4),
                             b_syn_rows_equal_to_real_train_lines=bsyn_dup,
                             if_b_syn_copy_dropped=dict(real=uniq, b_syn=bsyn_dedup, share=round(uniq / (uniq + bsyn_dedup), 4)),
                             real_lines_not_in_b_syn=real_new_vs_bsyn),
        b2_weight_1_over_count=dict(note='행은 그대로, 요청줄별 가중치 1/반복수 → 실제 정상 가중치 합 = 고유 줄 수', weight_sum=uniq,
                                    share_by_weight=round(uniq / (uniq + len(S['B_syn'])), 4)),
        attack_rows=len(S['A_pub']))


out['repetition'] = {'ga_line_group': benign_share(ga_train), 'na_run_split': benign_share(S['run1']), 'da_run_crossfit': benign_share(S['R19'])}
out['repetition_top_lines_R19'] = collections.Counter(kk(r) for r in S['R19']).most_common(12)

# ---------------------------------------------------------------- denominators for the evaluation tables
def denom(rows, train_rows):
    t_kk, t_kr = keys(train_rows, kk), keys(train_rows, kr)
    r19_kk, r19_kr = keys(S['R19'], kk), keys(S['R19'], kr)
    seen_kk = [r for r in rows if kk(r) in t_kk]
    unseen_kk = [r for r in rows if kk(r) not in t_kk]
    unseen_kr = [r for r in rows if kr(r) not in t_kr]
    return dict(all_rows=len(rows), unique_kk=len(keys(rows, kk)), unique_kr=len(keys(rows, kr)),
                not_in_r19_kk=dict(rows=sum(kk(r) not in r19_kk for r in rows), unique=len({kk(r) for r in rows if kk(r) not in r19_kk})),
                not_in_r19_kr=dict(rows=sum(kr(r) not in r19_kr for r in rows), unique=len({kr(r) for r in rows if kr(r) not in r19_kr})),
                in_training_kk=dict(rows=len(seen_kk), unique=len(keys(seen_kk, kk))),
                not_in_training_kk=dict(rows=len(unseen_kk), unique=len(keys(unseen_kk, kk))),
                not_in_training_kr=dict(rows=len(unseen_kr), unique=len(keys(unseen_kr, kr))))


train_sets = {'ga_line_group': S['A_pub'] + S['B_syn'] + ga_train, 'na_run_split': S['A_pub'] + S['B_syn'] + S['run1'],
              'da_run_crossfit': S['A_pub'] + S['B_syn'] + S['R19']}
out['denominators'] = {opt: {t: denom(S[t], tr) for t in ('R23', 'run3', 'run4', 'T_browser', 'T_artex', 'T_hardneg', 'T_hardneg_hold')}
                       for opt, tr in train_sets.items()}

# ---------------------------------------------------------------- leak gate preview (must be 0) and label conflicts
gate = {}
for opt, tr in train_sets.items():
    for t in ('T_artex', 'T_hardneg', 'T_hardneg_hold', 'T_artex_ref'):
        gate[f'{opt}: {t}'] = overlap(t, tr)
gate['threshold R19 (all): T_artex/T_hardneg/hold'] = {t: overlap(t, S['R19']) for t in ('T_artex', 'T_hardneg', 'T_hardneg_hold')}
out['leak_gate_preview'] = gate
benign = S['B_syn'] + real
out['label_conflict'] = dict(a_pub_vs_benign=overlap(S['A_pub'], benign), t_artex_vs_benign=overlap('T_artex', benign))
json.dump(out, open('reports/j4/plan_counts.json', 'w'), ensure_ascii=False, indent=1)
print('written reports/j4/plan_counts.json', file=sys.stderr)
