#!/usr/bin/env python3
"""J2-3: hand features (B) and keyword flags (K) for every dataset row, and the excluded-field check. Local only.

The TF-IDF features (A) are fitted inside each training split by j2_train_eval.py (fitting them on all rows here would
leak validation and test text into the vocabulary). This script only runs a small smoke test of the A pipeline.
Outputs: data/j2/features_BK.csv (id + B + K columns), data/j2/feature_check.json
"""
import csv, json, os, random, resource, sys, time
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
from j2_common import SEED, FORBIDDEN, features_B, features_K, normalize, check_feature_names

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
INPUT_COLUMNS = ('method', 'uri')          # the only columns a feature function may see
DATASET_COLUMNS = ['id', 'set', 'group', 'label', 'type', 'method', 'uri', 'j1_no']


def featurize(pairs):
    """pairs: iterable of (method, uri). Nothing else is accepted."""
    out = []
    for method, uri in pairs:
        f = features_B(method, uri)
        f.update(features_K(method, uri))
        out.append(f)
    return out


started = time.time()
with open('data/j2/dataset.csv', newline='') as handle:
    reader = csv.DictReader(handle)
    assert reader.fieldnames == DATASET_COLUMNS, reader.fieldnames
    rows = list(reader)
inputs = [tuple(r[c] for c in INPUT_COLUMNS) for r in rows]
feats = featurize(inputs)
b_cols = list(features_B('GET', '/'))
k_cols = list(features_K('GET', '/'))
cols = b_cols + k_cols
with open('data/j2/features_BK.csv', 'w', newline='') as handle:
    w = csv.writer(handle)
    w.writerow(['id'] + cols)
    for r, f in zip(rows, feats):
        w.writerow([r['id']] + [f[c] for c in cols])

check = dict(
    dataset_columns=DATASET_COLUMNS,
    dataset_forbidden_columns=[c for c in DATASET_COLUMNS if c.lower() in FORBIDDEN],
    feature_input_columns=list(INPUT_COLUMNS),
    b_columns=b_cols, k_columns=k_cols, n_b=len(b_cols), n_k=len(k_cols),
    forbidden_names_checked=list(FORBIDDEN),
    forbidden_in_feature_names=check_feature_names(cols),
    note='group(형태 ID·출발지 표시·템플릿·페이로드)과 j1_no는 분할·집계에만 쓰고 특징 함수에 넘기지 않는다',
)

# smoke test of the A pipeline (char n-gram TF-IDF on the normalized path?query only) on 300 training rows
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
rng = random.Random(SEED)
train = [r for r in rows if r['set'] in ('B_syn', 'A_pub')]
sample = rng.sample(train, 300)
smoke = {}
for digits in (False, True):
    vec = TfidfVectorizer(analyzer='char', ngram_range=(2, 5), min_df=2, sublinear_tf=True, lowercase=False, dtype=np.float32,
                          preprocessor=lambda u, d=digits: normalize(u, digits=d))
    X = vec.fit_transform([r['uri'] for r in sample])
    names = vec.get_feature_names_out()
    smoke[f'digits_{"replace" if digits else "keep"}'] = dict(shape=list(X.shape), nnz=int(X.nnz), example_ngrams=[str(n) for n in names[:5]])
check['tfidf_smoke'] = smoke
check['peak_rss_mb'] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
check['seconds'] = round(time.time() - started, 1)
json.dump(check, open('data/j2/feature_check.json', 'w'), ensure_ascii=False, indent=1)
print(json.dumps({k: check[k] for k in ('dataset_forbidden_columns', 'feature_input_columns', 'n_b', 'n_k', 'forbidden_in_feature_names', 'tfidf_smoke', 'peak_rss_mb', 'seconds')}, ensure_ascii=False), file=sys.stderr)
if check['dataset_forbidden_columns'] or check['forbidden_in_feature_names']:
    sys.exit('STOP: excluded field found')
