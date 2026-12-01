#!/usr/bin/env python3
"""관찰 일일 점검 보조: fiveeyes_web 원문을 설치된 묶음 코드 그대로 다시 채점한다(점수 일치 대조용).

  /opt/fiveeyes-ml/venv/bin/python -I -B rescore.py --base /opt/fiveeyes-ml --in IN.csv --out OUT.csv

IN.csv: record_key,_raw  →  OUT.csv: record_key,kind,risk (kind = dummy | parse_fail | scored, risk는 scored만)
설치본과 같은 순서로 부른다: integrity.import_libs → check_features → Scorer.risks, record.parse·is_dummy.
OUT.csv에는 위험도가 들어 있다. 부르는 쪽(daily_check.py)이 작업 폴더째 지운다. 화면에는 아무 값도 내지 않는다.
"""
import argparse
import csv
import os
import sys
from types import SimpleNamespace


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', required=True)
    ap.add_argument('--in', dest='inp', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    base = os.path.abspath(a.base)
    sys.path.insert(0, base)
    from scorer import integrity, record
    from scorer.score import Scorer

    cfg = SimpleNamespace(lib_dir=os.path.join(base, 'lib'))
    j2, _ = integrity.import_libs(cfg)
    feats = integrity.check_features(j2, os.path.join(base, 'model', 'build_report.json'))
    scorer = Scorer(os.path.join(base, 'model', 'm3_final.joblib'), j2, feats)

    rows = list(csv.DictReader(open(a.inp, newline='', encoding='utf-8')))
    kinds, pairs, keys = {}, [], []
    for r in rows:
        p = record.parse(j2.REX, r['_raw'])
        if record.is_dummy(p):
            kinds[r['record_key']] = 'dummy'
        elif p is None:
            kinds[r['record_key']] = 'parse_fail'
        else:
            kinds[r['record_key']] = 'scored'
            pairs.append((p['method'], p['uri']))
            keys.append(r['record_key'])
    risks = dict(zip(keys, scorer.risks(pairs))) if pairs else {}
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', newline='', encoding='utf-8') as h:
        w = csv.writer(h)
        w.writerow(['record_key', 'kind', 'risk'])
        for k, kind in kinds.items():
            w.writerow([k, kind, risks.get(k, '')])
    print(f'rescore rows={len(rows)} scored={len(keys)} dummy={sum(1 for v in kinds.values() if v == "dummy")} '
          f'parse_fail={sum(1 for v in kinds.values() if v == "parse_fail")}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
