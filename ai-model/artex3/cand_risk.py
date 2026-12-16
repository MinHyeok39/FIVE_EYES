#!/usr/bin/env python3
"""불합격 후보 m3_cand(참고) 채점 도우미. stdin JSON [[method, uri], ...] → stdout JSON [0|1, ...](38 이상이면 1).
점수 숫자는 내보내지 않는다. 00_criteria.md 5절대로 ~/fe-ml/.venv-ml/bin/python -I 로 실행한다.
"""
import hashlib, json, sys

FE = '/home/five/fe-ml/'
SHA = {FE + 'models/j7/m3_cand.joblib': 'e9e7bbd381f9654015d55230911cde765090ced94d14874db55a0ea5076d4922',
       FE + 'scripts/j7_common.py': '5e53617156fa8ddb9c11f41e574745c6ffe3f9b7a4294ce2d97438dd8e2f2c94'}
for p, want in SHA.items():
    if hashlib.sha256(open(p, 'rb').read()).hexdigest() != want:
        sys.exit('멈춤: 후보 파일 sha 다름')
sys.path.insert(0, FE + 'scripts')
import joblib  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import j7_common as j7  # noqa: E402

br = json.load(open(FE + 'data/j4/build_report.json'))
FEATS = br['b_columns'] + br['k_columns']
pairs = json.load(sys.stdin)
if not pairs:
    print('[]')
    sys.exit(0)
model = joblib.load(FE + 'models/j7/m3_cand.joblib')
df = pd.DataFrame([{'uri': u, **j7.features_B(m, u), **j7.features_K(m, u)} for m, u in pairs])[['uri'] + FEATS]
r = np.rint(100 * model.predict_proba(df)[:, 1]).astype(int)
print(json.dumps([int(v >= 38) for v in r]))
