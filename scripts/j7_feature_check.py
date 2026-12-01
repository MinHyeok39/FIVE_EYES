#!/usr/bin/env python3
"""J7: j7_common.py가 키워드 표시(K)만 빼고 j2_common.py와 같은 값을 내는지 검사한다. 집계만 출력·저장한다.
입력: data/j4/dataset.csv(전 세트), data/j4/real_normal_n1.csv, data/j4/confirm_20261125/confirm_count_input_V01-V03.csv
출력: reports/j7/feature_check.json(0400). 이미 있으면 멈춘다.
  .venv-ml/bin/python -I scripts/j7_feature_check.py
"""
import csv, hashlib, inspect, json, os, sys
from collections import Counter, defaultdict

os.chdir(os.path.expanduser('~/fe-ml'))
sys.path.insert(0, 'scripts')
import j2_common as j2  # noqa: E402
import j7_common as j7  # noqa: E402

OUT = 'reports/j7/feature_check.json'
if os.path.exists(OUT):
    sys.exit('멈춤: 출력 있음')
sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
assert sha('scripts/j2_common.py').startswith('996f6d8a')

same_objects = {
    'REX': j2.REX.pattern == j7.REX.pattern, 'FORBIDDEN': j2.FORBIDDEN == j7.FORBIDDEN, 'ML_TYPES': j2.ML_TYPES == j7.ML_TYPES,
    'SEED': j2.SEED == j7.SEED, 'KEYWORDS': j2.KEYWORDS == j7.KEYWORDS, 'SPECIALS': j2.SPECIALS == j7.SPECIALS, 'EXT_CLASS': j2.EXT_CLASS == j7.EXT_CLASS,
    'features_B 소스': inspect.getsource(j2.features_B) == inspect.getsource(j7.features_B),
    'normalize 소스': inspect.getsource(j2.normalize) == inspect.getsource(j7.normalize),
    'decode2 소스': inspect.getsource(j2.decode2) == inspect.getsource(j7.decode2),
    'build_uri 소스': inspect.getsource(j2.build_uri) == inspect.getsource(j7.build_uri),
    'norm_value 소스': inspect.getsource(j2.norm_value) == inspect.getsource(j7.norm_value),
    'K 열 이름·순서': list(j2.features_K('GET', '/')) == list(j7.features_K('GET', '/')),
    'B 열 이름·순서': list(j2.features_B('GET', '/')) == list(j7.features_B('GET', '/')),
}

inputs = []
for r in csv.DictReader(open('data/j4/dataset.csv', encoding='utf-8')):
    inputs.append((r['set'] + (' 정상' if r['label'] == '0' else ' 공격'), r['method'], r['uri']))
for r in csv.DictReader(open('data/j4/real_normal_n1.csv', encoding='utf-8')):
    inputs.append(('실제 정상 11/19', r['method'], r['uri']))
for r in csv.DictReader(open('data/j4/confirm_20261125/confirm_count_input_V01-V03.csv', encoding='utf-8')):
    inputs.append(('확인용 수집 11/25', r['method'], r['uri']))

b_diff = n_diff = 0
k_diff = defaultdict(Counter)
rows_with_k_diff = Counter()
n_by = Counter()
for s, m, u in inputs:
    n_by[s] += 1
    b_diff += j2.features_B(m, u) != j7.features_B(m, u)
    n_diff += j2.normalize(u) != j7.normalize(u)
    k2, k7 = j2.features_K(m, u), j7.features_K(m, u)
    if k2 != k7:
        rows_with_k_diff[s] += 1
        for f in k2:
            if k2[f] != k7[f]:
                k_diff[f'{f} {k2[f]}→{k7[f]}'][s] += 1
out = {'입력 행': dict(n_by), '입력 합': len(inputs), '같은 정의(소스·상수)': same_objects,
       'B가 다른 행': b_diff, 'normalize가 다른 행': n_diff,
       'K가 다른 행(세트별)': dict(rows_with_k_diff), 'K 차이(표시·방향별 세트별 행)': {k: dict(v) for k, v in sorted(k_diff.items())},
       'j2_common sha256': sha('scripts/j2_common.py'), 'j7_common sha256': sha('scripts/j7_common.py')}
ok = all(same_objects.values()) and b_diff == 0 and n_diff == 0
out['판정'] = '키워드 표시 말고는 같음' if ok else '다름 있음'
fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
with os.fdopen(fd, 'w', encoding='utf-8') as h:
    h.write(json.dumps(out, ensure_ascii=False, indent=1) + '\n')
print(json.dumps(out, ensure_ascii=False, indent=1))
sys.exit(0 if ok else 1)
