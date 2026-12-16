"""Evidence for risk >= 38 only, from the locked j5_explain.py (method and rules unchanged, V1 9/16 failed and kept).

Shown (11/24 decision, '참고용'): location (path segment or parameter value), keyword flags (kw_*), file extension.
Hidden: character n-gram fragments, percent-encoding features and every other hand feature. At most 3 items, j5 order.
At most EXPLAIN_CAP computations per run; identical (method, uri) are computed once per run.
"""
import os

from . import config as C
from .record import MASK, sensitive_values

NOTE = '참고용'
EXT_PREFIX = '확장자 종류: '


def select(res, keyword_labels):
    """(items, kinds) kept from a j5 explain() result."""
    items, kinds = [], []
    loc = res.get('location')
    if loc and loc.get('label'):
        items.append(loc['label'])
        kinds.append('location')
    for it in res.get('items') or []:
        label = it.get('label', '')
        if label in keyword_labels:
            items.append(label)
            kinds.append('keyword')
        elif label.startswith(EXT_PREFIX):
            items.append(label)
            kinds.append('ext')
    return items[:3], kinds[:3]


def scrub(items, secrets):
    out = []
    for text in items:
        for s in sorted(secrets, key=len, reverse=True):
            if s in text:
                text = text.replace(s, MASK)
        out.append(text)
    return out


class Evidence:
    def __init__(self, cfg, j5):
        self.cfg, self.j5 = cfg, j5
        self.keyword_labels = set(j5.K_LABEL.values())
        self.explainer = None
        self.cache = {}
        self.computed = 0
        self.counts = {'ok': 0, 'none_shown': 0, 'omitted': 0, 'mismatch': 0, 'error': 0}

    def _explainer(self):
        if self.explainer is None:
            # absolute paths: j5 joins them onto ~/fe-ml, and os.path.join keeps an absolute second part
            self.explainer = self.j5.Explainer(model_path=os.path.abspath(self.cfg.model_path),
                                               baseline_path=os.path.abspath(self.cfg.baseline_path))
        return self.explainer

    def get(self, method, uri, risk):
        """Returns (items, kinds, status). status: n/a, ok, none_shown, omitted, mismatch, error."""
        if risk is None or risk < C.THRESHOLD:
            return [], [], 'n/a'
        key = (method, uri)
        if key in self.cache:
            out = self.cache[key]
        elif self.computed >= self.cfg.explain_cap:
            out = ([], [], 'omitted')
        else:
            self.computed += 1
            try:
                res = self._explainer().explain(method, uri)
                if not res.get('computed') or int(res.get('risk', -1)) != risk:
                    out = ([], [], 'mismatch')
                else:
                    items, kinds = select(res, self.keyword_labels)
                    items = scrub(items, sensitive_values(uri.partition('?')[2]))
                    out = (items, kinds, 'ok' if items else 'none_shown')
            except Exception:          # evidence must never stop scoring
                out = ([], [], 'error')
            self.cache[key] = out
        self.counts[out[2]] += 1
        return out
