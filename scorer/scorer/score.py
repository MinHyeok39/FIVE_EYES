"""Scoring with the locked final M3 and the locked feature code, exactly as reports/j4/j4_final_test.py:
risk = np.rint(100 * predict_proba(['uri'] + B + K)[:, 1]).astype(int)."""
import joblib
import numpy as np
import pandas as pd


class Scorer:
    def __init__(self, model_path, j2, feats):
        self.model = joblib.load(model_path)
        self.j2 = j2
        self.feats = list(feats)
        self.inputs = ['uri'] + self.feats

    def risks(self, pairs):
        """pairs: list of (method, uri). Each distinct pair is scored once (the score depends on method and uri only)."""
        uniq = list(dict.fromkeys(pairs))
        if not uniq:
            return []
        rows = []
        for method, uri in uniq:
            f = self.j2.features_B(method, uri)
            f.update(self.j2.features_K(method, uri))
            rows.append(f)
        X = pd.DataFrame(rows, columns=self.feats)
        X.insert(0, 'uri', [u for _, u in uniq])
        r = np.rint(100 * self.model.predict_proba(X[self.inputs])[:, 1]).astype(int)
        by = {p: int(v) for p, v in zip(uniq, r)}
        return [by[p] for p in pairs]
