#!/usr/bin/env python3
"""J4-4: write the table part of reports/j4/재학습_예비평가_보고서.md from the J4 result files (no model is run).

Inputs : reports/j4/{results.json, thresholds.json, artex_shapes.csv, e2.csv, fp_lines.csv, test_risks.csv, run_meta.json}
Output : reports/j4/재학습_예비평가_보고서.md  (narrative sections are marked <!-- 해석 --> etc. and filled in by hand afterwards)
"""
import csv, json, os, sys
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'reports/j4/재학습_예비평가_보고서.md'
if os.path.exists(OUT):
    sys.exit(f'refused: {OUT} exists')
R = json.load(open('reports/j4/results.json'))
META = json.load(open('reports/j4/run_meta.json'))
V = ['P-M2@원래', 'P-M2@새규칙', 'P-M3@원래', 'P-M3@새규칙', 'N-M2', 'N-M3']
M = ['P-M2', 'P-M3', 'N-M2', 'N-M3']
T = ['0.5%', '1%', '2%']
VTH = {'P-M2@원래': R['thresholds']['prototype_original']['P-M2'], 'P-M2@새규칙': R['thresholds']['new_rule']['P-M2'],
       'P-M3@원래': R['thresholds']['prototype_original']['P-M3'], 'P-M3@새규칙': R['thresholds']['new_rule']['P-M3'],
       'N-M2': R['thresholds']['new_rule']['N-M2'], 'N-M3': R['thresholds']['new_rule']['N-M3']}
L = []
w = L.append


def pct(x):
    return f'{100 * x:.2f}%'


def table(head, rows):
    w('| ' + ' | '.join(head) + ' |')
    w('|' + '---|' * len(head))
    for r in rows:
        w('| ' + ' | '.join(str(c) for c in r) + ' |')
    w('')


w('# 웹 AI 위험도 모델 재학습 예비 평가 보고서 (J4)')
w('')
w('<!-- 머리말 -->')
w('')
w('## 1. 요약')
w('')
w('<!-- 요약 -->')
w('')
w('## 2. 비교 대상과 기준점')
w('')
w('- P-M2·P-M3: 프로토타입(models/j2, 다시 학습하지 않음). "원래"는 J2 기준점(B_syn 검증 오탐률 기준), "새규칙"은 같은 모델에 새 기준점 규칙을 적용한 것.')
w('- N-M2·N-M3: 새 모델(models/j4). fit = J2 fit 6,525행 + 실제 정상 1차 133줄, cal·val = J2와 같은 행.')
w('- 새 기준점 규칙: 실제 정상 11/19 2차 790행(R_thr)에서 오탐률이 0.5% / 1% / 2% 이하가 되는 가장 낮은 정수 위험도. 시험 세트를 보지 않고 정했다.')
w('')
table(['모델·기준점', '0.5%', '1%', '2%', 'R_thr 실제 오탐 행(0.5/1/2%)', 'B_syn 검증 오탐률(참고, 0.5/1/2%)'],
      [[v] + [VTH[v][t] for t in T] + [' / '.join(str(R['fpr']['R_thr(기준점 세트)'][f'{v}|{t}']['fp_rows']) for t in T),
                                       ' / '.join(pct(R['fpr']['B_syn 검증(참고)'][f'{v}|{t}']['fpr']) for t in T)] for v in V])
w(f"- R_thr 790행의 허용 오탐 행은 0.5% 3행, 1% 7행, 2% 15행이다. 같은 줄이 여러 번 반복되므로 세 기준점이 같은 값으로 모이는 경우가 많다.")
w(f"- 검증 세트 PR-AUC(참고, A_pub+B_syn val 2,175행): " + ', '.join(f"{m} {R['val_auc'][m]['pr_auc']:.4f}" for m in M) + '.')
w(f"- 재현성 확인: 프로토타입 구성(실제 정상 없이)을 같은 코드로 다시 학습한 모델과 models/j2의 R_thr 점수 차이 최대값 M2 {R['reproducibility']['M2']['max_abs_prob_diff']}, M3 {R['reproducibility']['M3']['max_abs_prob_diff']} (완전히 같음).")
w('')

# ---------------------------------------------------------------- ARTEX
w('## 3. ARTEX 16개 형태 (T_artex 498행)')
w('')
rows = []
for v in V:
    for t in T:
        a = R['artex'][f'{v}|{t}']
        rows.append([v, t, VTH[v][t], f"{a['rows']} ({pct(a['recall'])})", f"{a['shapes_any']}/16", f"{a['suricata_missed_shapes_caught']}/{a['suricata_missed_shapes_total']}",
                     ' '.join(a['missed_shapes']) or '-'])
table(['모델·기준점', '목표', '기준점', '탐지 행', '탐지 형태', 'Suricata 미탐 형태 중 경보', '놓친 형태'], rows)
w(f"- Suricata 미탐 형태(v1 미탐 범위 상한 > 0) 13개: {' '.join(R['suricata_missed_shapes'])}. A13·A15·A16은 v1에서 Suricata가 잡은 형태다.")
w('- 탐지 형태는 그 형태의 행 중 하나라도 경보가 나면 센다. 이번 결과에서는 탐지한 형태의 모든 행이 함께 경보됐다(형태별 위험도가 행마다 같음).')
w('')
w('형태별 위험도와 1% 기준점 경보(행 수):')
w('')
sh = list(csv.DictReader(open('reports/j4/artex_shapes.csv', newline='')))
table(['형태', '유형', '요청줄', '행', 'v1 Suricata 미탐', 'Suricata 미탐'] + [f'위험도 {m}' for m in M] + [f'{v} 1%' for v in V],
      [[s['shape_id'], s['type'], '`' + s['request_line'][:60].replace('|', '\\|') + '`', s['rows'], s['v1_suricata_miss'], 'O' if s['suricata_missed'] == '1' else '-']
       + [s[f'risk_{m}'] for m in M] + [s[f'det_{v}_1%'] for v in V] for s in sh])

# ---------------------------------------------------------------- E2
w('## 4. 처음 보는 공격 유형 재현율 (E2, 유형 하나씩 빼고 다시 학습)')
w('')
e2 = list(csv.DictReader(open('reports/j4/e2.csv', newline='')))
types = list(dict.fromkeys(r['type'] for r in e2))
get = lambda comp, mid, typ, col: next(r[col] for r in e2 if r['composition'] == comp and r['model'] == mid and r['type'] == typ)
rows = []
for typ in types:
    rows.append([typ, get('N', 'M2', typ, 'held_rows')] + [f"{float(get(c, mid, typ, 'recall_1%')):.3f}" for mid in ('M2', 'M3') for c in ('N', 'P', 'J2(옛 규칙)')]
                + [f"{get('N', 'M3', typ, 'thr_1%')} / {get('P', 'M3', typ, 'thr_1%')}"])
em = R['e2_mean']
rows.append(['**평균(1%)**', ''] + [f"**{em[f'{c}-{mid}']['1%']:.3f}**" for mid in ('M2', 'M3') for c in ('N', 'P', 'J2(옛 규칙)')] + [''])
table(['유형', '뺀 행', 'N-M2', 'P-M2(새규칙)', 'J2-M2(옛 규칙)', 'N-M3', 'P-M3(새규칙)', 'J2-M3(옛 규칙)', 'M3 1% 기준점 N / P'], rows)
table(['구성-모델', '평균 0.5%', '평균 1%', '평균 2%'], [[k] + [f"{v[t]:.3f}" for t in T] for k, v in em.items()])
w('- N: 새 구성(실제 정상 133줄 포함), P: 프로토타입 구성을 새 기준점 규칙으로 다시 돌린 것, J2(옛 규칙): reports/j2/e2.json 값(기준점이 B_syn 검증 기준이라 규칙이 다름).')
w('- 각 E2 모델의 기준점은 그 모델로 R_thr를 채점해 같은 규칙으로 다시 계산했다.')
w('')

# ---------------------------------------------------------------- false positives
F = R['fpr']


def cell(name, v, t, unique=False):
    x = F[name][f'{v}|{t}']
    return f"{x['fp_unique']}줄 ({pct(x['fpr_unique'])})" if unique else f"{x['fp_rows']} ({pct(x['fpr'])})"


w('## 5. 오탐')
w('')
w('### 5-1. 실제 정상 11/23 (3·4차, R_test)')
w('')
rows = [[v, t, VTH[v][t], cell('R_test 전체', v, t), cell('R_test 전체', v, t, True), cell('R_test 학습에 없던 줄', v, t), cell('R_test 학습에 없던 줄', v, t, True),
         cell('R_test 학습에 있던 줄', v, t), cell('R_test 3차', v, t), cell('R_test 4차', v, t), F['R_test 작은따옴표 줄'][f'{v}|{t}']['fp_rows']] for v in V for t in T]
table(['모델·기준점', '목표', '기준점', '전체 2,010행', '고유 297줄', '학습에 없던 302행', '학습에 없던 199줄', '학습에 있던 1,708행', '3차 1,061행', '4차 949행', '작은따옴표 24행 중'], rows)
w(f"- 참고: 11/19에 없던 줄(222행/152줄) 기준 값은 reports/j4/fpr.csv의 `R_test 11/19에 없던 줄`에 있다.")
w('')
w('### 5-2. 실제 브라우저 정상 (T_browser 88행)')
w('')
table(['모델·기준점', '목표', '전체 88행', '학습에 있던 67행', '학습에 없던 21행'],
      [[v, t, cell('T_browser 전체', v, t), cell('T_browser 학습에 있던 줄', v, t), cell('T_browser 학습에 없던 줄', v, t)] for v in V for t in T])
w('### 5-3. 헷갈리는 정상 입력 (T_hardneg 107행, 참고)')
w('')
w('생성기 입력 목록에 비슷한 예(이름·소유격의 작은따옴표 등)가 있어 독립 시험 세트가 아니다. 결과는 참고로만 본다.')
w('')
table(['모델·기준점', '목표', '오탐 행', '오탐 형태(15개 중)', '작은따옴표 22행 중 오탐'],
      [[v, t, cell('T_hardneg(참고)', v, t), F['T_hardneg(참고)'][f'{v}|{t}']['fp_unique'], F['T_hardneg 작은따옴표 줄(참고)'][f'{v}|{t}']['fp_rows']] for v in V for t in T])
w('### 5-4. 보류 14행 (위험도만)')
w('')
table(['형태', '요청줄(디코딩)', '행'] + [f'위험도 {m}' for m in M],
      [[gid, '`' + h['decoded'] + '`', h['n']] + [h[m] for m in M] for gid, h in R['hold_risk'].items()])

# ---------------------------------------------------------------- ops
w('## 6. 운영 관점 추정 — 정상 1만 건당 예상 오경보 수')
w('')
w('R_test(11/23 2,010행) 전체 건수 기준 오탐률 × 10,000. 3·4차 실행 묶음의 요청 구성(생성기)을 운영 트래픽으로 본다는 가정이 들어 있다.')
w('')
table(['모델·기준점', '0.5% 기준점', '1% 기준점', '2% 기준점'], [[v] + [R['ops_per_10k'][v][t] for t in T] for v in V])
w('- 하루 1만 건 가정: 하루 예상 오경보 수는 위 표의 값과 같다(예: N-M3 1% 기준점이면 하루 약 ' + f"{R['ops_per_10k']['N-M3']['1%']:.0f}" + '건).')
w('')

# ---------------------------------------------------------------- fp list
w('## 7. 오탐 목록 (어느 모델·기준점에서든 경보가 난 정상 줄)')
w('')
fp = list(csv.DictReader(open('reports/j4/fp_lines.csv', newline='')))


def fp_table(rows_):
    table(['세트', '학습', '행', '요청줄(디코딩)'] + [f'위험도 {m}' for m in M] + [f'경보 {v}' for v in V],
          [[r['set'], 'O' if r['in_train'] == '1' else '-', r['rows'], '`' + r['decoded'].replace('|', '\\|') + '`'] + [r[f'risk_{m}'] for m in M]
           + [r[f'alert_{v}'] for v in V] for r in rows_])


w('### 7-1. 작은따옴표가 든 줄')
w('')
fp_table([r for r in fp if r['quote'] == '1'])
w('### 7-2. 그 밖의 줄')
w('')
fp_table([r for r in fp if r['quote'] != '1'])
w('- "학습" O: 그 요청줄(숫자 그대로 비교)이 새 모델 학습 데이터(A_pub·B_syn·실제 1차)에 있다. 경보 칸은 경보가 난 기준점(0.5%/1%/2%), "-"는 경보 없음.')
w('')

# ---------------------------------------------------------------- threshold-free reference
w('## 8. 추가 참고: 위험도 분포와 분리도 (기준점과 무관, 결과 해석용)')
w('')
tr = pd.read_csv('reports/j4/test_risks.csv', dtype={'run': str}, keep_default_na=False)
art, rt, thr = tr[tr.set == 'T_artex'], tr[tr.set == 'R_test'], tr[tr.set == 'R_thr']
un = rt[rt.in_train_kk == 0]
rows = []
for m in M:
    c = f'risk_{m}'
    qs = lambda s: '/'.join(str(int(np.percentile(s[c], p))) for p in (50, 90, 99)) + f" / {int(s[c].max())}"
    auc = roc_auc_score(np.r_[np.ones(len(art)), np.zeros(len(rt))], np.r_[art[c], rt[c]])
    auc_u = roc_auc_score(np.r_[np.ones(len(art)), np.zeros(len(un))], np.r_[art[c], un[c]])
    rows.append([m, f"{int(art[c].min())} / {int(art[c].median())}", qs(thr), qs(rt), qs(un), f'{auc:.4f}', f'{auc_u:.4f}'])
table(['모델', 'ARTEX 최소/중앙', 'R_thr p50/p90/p99/최대', 'R_test p50/p90/p99/최대', 'R_test 학습에 없던 줄 p50/p90/p99/최대', 'AUC ARTEX vs R_test', 'AUC ARTEX vs R_test 학습에 없던 줄'], rows)
w('- 이 표는 기준점을 고르는 데 쓰지 않았다. 기준점 규칙이 결과에 준 영향을 설명하려고 같은 점수에서 계산한 기술 통계다.')
w('')

# ---------------------------------------------------------------- run
w('## 9. 학습 시간·메모리')
w('')
fits = META['fits']
fs = lambda pre: [f for f in fits if f['label'].startswith(pre)]
table(['항목', '값'], [
    ['실행', 'systemd-run --user --scope --unit=fe-ml-j4-train -p MemoryMax=900M -p MemorySwapMax=0, nice -n 19, OMP/OPENBLAS/MKL 1스레드, RF n_jobs=1'],
    ['시작 시 가용 메모리', f"{META['mem_available_start_mb']}MB (14:22:19 1,394MB → 1분 뒤 14:23:19 1,408MB에서 시작)"],
    ['전체 시간', f"{META['seconds']}초 (학습 {len(fits)}회)"],
    ['최종 N-M2 / N-M3 학습', ' / '.join(f"{f['seconds']}초" for f in fs('final'))],
    ['재현성 확인 P-M2 / P-M3', ' / '.join(f"{f['seconds']}초" for f in fs('repro'))],
    ['E2 32회', f"합 {sum(f['seconds'] for f in fs('E2')):.1f}초 (M3 회당 {np.mean([f['seconds'] for f in fs('E2') if '-M3 ' in f['label']]):.1f}초, M2 회당 {np.mean([f['seconds'] for f in fs('E2') if '-M2 ' in f['label']]):.1f}초)"],
    ['최대 RSS', f"{META['peak_rss_mb']}MB"],
    ['cgroup memory.peak', f"{int(META['cgroup_info']['memory.peak']) / 2**20:.1f}MiB (memory.max {META['cgroup_info']['memory.max']}, swap.max {META['cgroup_info']['memory.swap.max']})"],
    ['oom / oom_kill', f"{META['oom']} / {META['oom_kill']}"],
    ['버전', f"Python {META['python']}, scikit-learn {META['sklearn']}, numpy {META['numpy']}, pandas {META['pandas']}"],
])
w('<!-- 해석 -->')
w('')
w('<!-- 한계 -->')
w('')
w('<!-- 다음 단계 -->')
w('')
w('<!-- 파일 -->')
w('')
open(OUT, 'w').write('\n'.join(L))
print(f'written {OUT} ({len(L)} lines)', file=sys.stderr)
