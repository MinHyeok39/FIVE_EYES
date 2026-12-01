#!/usr/bin/env python3
"""J5: score explanation (점수 근거 표시) for the final new M3 (models/j4/m3_final.joblib), threshold 38. Approved 2026-11-23.

The score is always the official one (CalibratedClassifierCV.predict_proba). An explanation never changes it; if the reconstructed
score differs from the official score, no explanation is given.
  (가) feature occlusion in model-input space (550 columns: 500 char n-grams, 39 hand features, 11 keyword flags), units ranked by the
       drop of the HGB raw score (decision_function); a unit is eligible when the drop >= delta (1 risk point at 38, in raw scale)
  (나) location occlusion: each parameter value and the last path segment emptied, rescored through the full feature path
  (다) joint removal of the top units; if still >= 38 -> dispersion, plus the family (A/B/K) whose removal lowers the raw score most
Rules were fixed before any computation in reports/j5/expected_fixed.json ('방법_해석').
Sensitive parameters (name contains password, passwd, pwd, token, key, secret, session, auth, otp) are shown as ***.
Text taken from the request has control/format characters (Unicode C*) removed and is cut to 30 characters. Display must HTML-escape.

CLI (no files written): reads 'METHOD URI' lines from stdin and prints one evidence line per request.
  --all    compute for risk < 38 too (on-demand mode)      --stats  print timing and peak RSS to stderr at the end
"""
import json, os, re, sys, time, unicodedata
from urllib.parse import unquote, unquote_plus

sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import joblib
from j2_common import normalize, features_B, features_K

THRESHOLD = 38
SENSITIVE = ('password', 'passwd', 'pwd', 'token', 'key', 'secret', 'session', 'auth', 'otp')
MAXLEN = 30
WS = re.compile(r'\s\s+')          # same whitespace collapse as sklearn's char analyzer
CIRCLED = '①②③④⑤'
EXT_NAME = {'none': '없음', 'php': 'PHP', 'static': '정적 파일', 'doc': '문서', 'archive': '압축·백업', 'config': '설정 파일', 'other': '기타'}
B_LABEL = {
    'len_path': '경로 길이 {v}자', 'len_query': '쿼리 길이 {v}자', 'n_params': '파라미터 {v}개', 'max_value_len': '가장 긴 값 {v}자',
    'entropy': '문자 다양성(엔트로피) {v}', 'path_depth': '경로 깊이 {v}단계',
    'cnt_quote1': "작은따옴표 ' {v}개", 'cnt_quote2': '큰따옴표 " {v}개', 'cnt_lt': '꺾쇠 < {v}개', 'cnt_gt': '꺾쇠 > {v}개',
    'cnt_lparen': '괄호 ( {v}개', 'cnt_rparen': '괄호 ) {v}개', 'cnt_lbrace': '중괄호 { {v}개', 'cnt_rbrace': '중괄호 } {v}개',
    'cnt_dollar': '$ {v}개', 'cnt_hash': '# {v}개', 'cnt_percent': '디코딩 뒤 % {v}개', 'cnt_semicolon': '; {v}개', 'cnt_pipe': '| {v}개',
    'cnt_backtick': '` {v}개', 'cnt_dotdot': '.. {v}개', 'cnt_backslash': '\\ {v}개', 'n_encoded': '퍼센트 인코딩 {v}글자',
    'double_encoded': '이중 인코딩(%25xx)', 'decode_passes': '디코딩 {v}번 필요', 'dot_segment': '점으로 시작하는 경로(.git, .env 등)',
    'backup_ext': '백업·압축 확장자(.bak, .zip 등)', 'url_scheme_in_value': '값 안에 URL {v}개'}
K_LABEL = {
    'kw_sql': "SQL 구문(union select, ' or ' 등)", 'kw_template': '템플릿 구문({{, ${, <%, #{)', 'kw_xss': '스크립트 삽입(<script, javascript: 등)',
    'kw_jndi': 'JNDI 조회(jndi:)', 'kw_traversal': '상위 폴더 이동(../)', 'kw_sysfile': '시스템 파일 이름(/etc/passwd 등)',
    'kw_cmd': '명령 실행 구문(; id, | cat, $( 등)', 'kw_internal_url': '내부 주소 URL(127.0.0.1, localhost 등)',
    'kw_wrapper': '래퍼 구문(php://, phar:// 등)', 'kw_nullbyte': '널 바이트', 'kw_ssi': 'SSI 구문(<!--#)'}
SPECIAL_NAME = {"'": "작은따옴표 '", '"': '큰따옴표 "', '<': '꺾쇠 <', '>': '꺾쇠 >', '(': '괄호 (', ')': '괄호 )', '{': '중괄호 {', '}': '중괄호 }',
                '$': '$ 기호', '#': '# 기호', '%': '% 기호', ';': '; 기호', '|': '| 기호', '`': '` 기호', '\\': '\\ 기호'}
FAMILY_NAME = {'A': '문자 조각', 'B': '손 특징', 'K': '키워드 표시'}


def clean(s, maxlen=MAXLEN):
    """Remove Unicode control/format characters (category C*, newlines included) and cut to maxlen (29 + '…')."""
    s = ''.join(ch for ch in s if unicodedata.category(ch)[0] != 'C')
    return s if len(s) <= maxlen else s[:maxlen - 1] + '…'


def is_sensitive(name):
    n = unquote_plus(name).lower()
    return any(k in n for k in SENSITIVE)


def decode_value(v):
    """Decoded forms of a raw query value (up to two passes, like decode2), lower-cased and whitespace-collapsed."""
    out, cur = [], v
    for _ in range(2):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
        out.append(WS.sub(' ', cur.lower()))
    if not out:
        out.append(WS.sub(' ', cur.lower()))
    return out


def is_hard(ngram):
    return all(ch.isalnum() or ch.isspace() for ch in ngram)


class Explainer:
    def __init__(self, model_path='models/j4/m3_final.joblib', baseline_path='models/j5/explain_baseline.json'):
        base = os.path.expanduser('~/fe-ml')
        self.bl = json.load(open(os.path.join(base, baseline_path)))
        self.cal = joblib.load(os.path.join(base, model_path))
        assert len(self.cal.calibrated_classifiers_) == 1
        cc = self.cal.calibrated_classifiers_[0]
        self.calibrator = cc.calibrators[0]
        self.pipe = getattr(cc.estimator, 'estimator', cc.estimator)
        self.pre, self.hgb = self.pipe[:-1], self.pipe[-1]
        self.feats = self.bl['feats']
        self.model_input = ['uri'] + self.feats
        self.ngrams = self.bl['ngrams']
        self.nA = len(self.ngrams)
        self.col = {f: self.nA + i for i, f in enumerate(self.feats)}
        self.delta = self.bl['delta_raw']
        self.count0, self.median, self.groups, self.kw = self.bl['b_count0'], self.bl['b_median'], self.bl['b_groups'], self.bl['k_cols']

    # ---------------------------------------------------------------------------------------------- scoring paths
    def frame(self, reqs):
        rows = []
        for m, u in reqs:
            rows.append({'uri': u, **features_B(m, u), **features_K(m, u)})
        return pd.DataFrame(rows)[self.model_input]

    def official(self, df):
        return np.rint(100 * self.cal.predict_proba(df[self.model_input])[:, 1]).astype(int)

    def transform(self, df):
        return np.asarray(self.pre.transform(df[self.model_input]), dtype=float)

    def raw(self, X):
        return self.hgb.decision_function(X)

    def risk_of_raw(self, r):
        return np.rint(100 * self.calibrator.predict(np.asarray(r, dtype=float))).astype(int)

    def score_batch(self, reqs):
        """Module path from (method, uri) only: features recomputed, reconstructed raw score -> risk. Used by V0."""
        df = self.frame(reqs)
        return self.risk_of_raw(self.raw(self.transform(df))), self.official(df)

    # ---------------------------------------------------------------------------------------------- units
    def units(self, x):
        out = []
        for j in np.nonzero(x[:self.nA])[0]:
            out.append(dict(uid=f'A:{self.ngrams[j]}', fam='A', set={int(j): 0.0}, ngram=self.ngrams[j]))
        for f in self.count0:
            c = self.col[f]
            if x[c] != 0:
                out.append(dict(uid=f'B:{f}', fam='B', set={c: 0.0}, feat=f, value=x[c]))
        for f, med in self.median.items():
            c = self.col[f]
            if x[c] != med:
                out.append(dict(uid=f'B:{f}', fam='B', set={c: float(med)}, feat=f, value=x[c]))
        for g, spec in self.groups.items():
            cols = [self.col[c] for c in spec['cols']]
            cur = spec['cols'][int(np.argmax([x[c] for c in cols]))]
            if cur != spec['base']:
                out.append(dict(uid=f'B:{g}', fam='B', set={self.col[c]: float(c == spec['base']) for c in spec['cols']}, group=g, value=cur))
        for f in self.kw:
            c = self.col[f]
            if x[c] != 0:
                out.append(dict(uid=f'K:{f}', fam='K', set={c: 0.0}, feat=f))
        return out

    @staticmethod
    def apply(x, sets):
        y = x.copy()
        for s in sets:
            for c, v in s.items():
                y[c] = v
        return y

    # ---------------------------------------------------------------------------------------------- request text structure
    def structure(self, uri):
        text = WS.sub(' ', normalize(uri))
        q = text.find('?')
        q = len(text) if q < 0 else q
        path = text[:q]
        last = path.rfind('/')
        regions = [(0, last + 1, '경로'), (last + 1, q, '파일 이름')]
        if q < len(text):
            pos = q + 1
            for part in text[q + 1:].split('&'):
                name, eq, _ = part.partition('=')
                nm = clean(name) or '(이름 없음)'
                regions.append((pos, pos + len(name) + len(eq), f'{nm} 이름'))
                regions.append((pos + len(name) + len(eq), pos + len(part), f'{nm} 값'))
                pos += len(part) + 1
        sens = []
        raw_query = uri.partition('?')[2]
        for part in raw_query.split('&') if raw_query else []:
            name, eq, val = part.partition('=')
            if eq and val and is_sensitive(name):
                for form in decode_value(val):
                    if not form:
                        continue
                    i = text.find(form)
                    while i >= 0:
                        sens.append((i, i + len(form)))
                        i = text.find(form, i + 1)
        return text, regions, sens

    @staticmethod
    def region_at(regions, p):
        for s, e, label in regions:
            if s <= p < e:
                return label
        return '요청'

    def ngram_place(self, ngram, text, regions, sens):
        occ, i = [], text.find(ngram)
        while i >= 0:
            occ.append((i, i + len(ngram)))
            i = text.find(ngram, i + 1)
        if not occ:
            return dict(span=None, region='요청', masked=False)
        free = [o for o in occ if not any(o[0] < e and s < o[1] for s, e in sens)]
        span = free[0] if free else occ[0]
        return dict(span=span, region=self.region_at(regions, span[0]), masked=not free)

    def unit_label(self, u, place=None):
        if u['fam'] == 'K':
            return K_LABEL[u['feat']]
        if u['fam'] == 'B':
            if 'group' in u:
                return ('확장자 종류: ' + EXT_NAME[u['value'][4:]]) if u['group'] == 'ext' else ('요청 방식: ' + u['value'][7:])
            v = u['value']
            v = f'{v:.2f}' if u['feat'] == 'entropy' else str(int(round(v)))
            return B_LABEL[u['feat']].replace('{v}', v)
        region = place['region'] if place else '요청'
        if place and place['masked']:
            return f'문자 조각 ***({region} 안)'
        ng = u['ngram']
        if len(ng) == 1 and ng in SPECIAL_NAME:
            return f'{SPECIAL_NAME[ng]} (문자 조각, {region} 안)'
        return f'문자 조각 "{clean(ng).replace(" ", "␠")}"({region} 안)'

    # ---------------------------------------------------------------------------------------------- location variants (나)
    def location_variants(self, uri):
        path, sep, query = uri.partition('?')
        out = []
        segs = path.split('/')
        idx = max((i for i, s in enumerate(segs) if s), default=None)
        if idx is not None:
            seg = clean(unquote(segs[idx]).lower())
            vpath = '/'.join(segs[:idx] + [''] + segs[idx + 1:])
            out.append(dict(kind='path', label=('파일 이름 ' if '.' in seg else '경로 조각 ') + seg, uri=vpath + sep + query, masked=False, frags=[seg]))
        parts = query.split('&') if query else []
        for i, part in enumerate(parts):
            name, eq, val = part.partition('=')
            if not eq or not val:
                continue
            nm = clean(unquote_plus(name).lower()) or '(이름 없음)'
            masked = is_sensitive(name)
            shown = '***' if masked else clean(decode_value(val)[-1])
            vparts = parts[:i] + [name + '='] + parts[i + 1:]
            out.append(dict(kind='param', label=f'{nm} 값 {shown}', uri=path + sep + '&'.join(vparts), masked=masked, frags=[nm, shown]))
        return out

    # ---------------------------------------------------------------------------------------------- explanation
    def explain(self, method, uri, on_demand=False):
        df0 = self.frame([(method, uri)])
        risk = int(self.official(df0)[0])
        head = f'위험도 {risk}(기준 {THRESHOLD})' if risk >= THRESHOLD else f'위험도 {risk}(기준 {THRESHOLD} 미만)'
        res = dict(risk=risk, computed=False, top3=[], items=[], fragments=[], masked=False)
        X0 = self.transform(df0)
        raw0 = float(self.raw(X0)[0])
        if int(self.risk_of_raw([raw0])[0]) != risk:
            res['line'] = head + ' · 근거 계산 불가(재계산 점수 불일치)'
            return res
        if risk < THRESHOLD and not on_demand:
            res['line'] = head + ' · 근거는 요청 시 계산'
            return res
        x0 = X0[0]
        units = self.units(x0)
        M = np.vstack([self.apply(x0, [u['set']]) for u in units]) if units else np.empty((0, X0.shape[1]))
        raws = self.raw(M) if len(units) else np.array([])
        risks = self.risk_of_raw(raws) if len(units) else np.array([], dtype=int)
        for u, r, k in zip(units, raws, risks):
            u['drop'], u['risk_after'] = raw0 - float(r), int(k)
        elig = sorted([u for u in units if u['drop'] >= self.delta], key=lambda u: (-u['drop'], u['uid']))
        top = elig[:3]
        text, regions, sens = self.structure(uri)
        places = {u['uid']: self.ngram_place(u['ngram'], text, regions, sens) for u in top if u['fam'] == 'A'}

        # (나) location
        variants = self.location_variants(uri)
        loc = None
        if variants:
            lraw = self.raw(self.transform(self.frame([(method, v['uri']) for v in variants])))
            for v, r in zip(variants, lraw):
                v['drop'] = raw0 - float(r)
                v['risk_after'] = int(self.risk_of_raw([r])[0])
            best = sorted(variants, key=lambda v: (-v['drop'], v['label']))[0]
            loc = best if best['drop'] >= self.delta else None

        # display merging of overlapping/adjacent n-grams among the top units
        groups, used = [], set()
        a_top = [u for u in top if u['fam'] == 'A' and places[u['uid']]['span'] is not None]
        for u in a_top:
            if u['uid'] in used:
                continue
            grp, (s, e) = [u], places[u['uid']]['span']
            changed = True
            while changed:
                changed = False
                for w in a_top:
                    if w['uid'] in used or w in grp:
                        continue
                    ws, we = places[w['uid']]['span']
                    if ws <= e and s <= we:
                        grp.append(w)
                        s, e = min(s, ws), max(e, we)
                        changed = True
            if len(grp) > 1:
                groups.append(dict(units=grp, span=(s, e)))
                used.update(w['uid'] for w in grp)

        # (다) joint, merged groups, families - one batch
        fam_sets = {f: [u['set'] for u in units if u['fam'] == f] for f in ('A', 'B', 'K')}
        rows, keys = [], []
        if len(top) >= 2:
            rows.append(self.apply(x0, [u['set'] for u in top])); keys.append(('joint', None))
        for gi, g in enumerate(groups):
            rows.append(self.apply(x0, [u['set'] for u in g['units']])); keys.append(('group', gi))
        for f, sets in fam_sets.items():
            if sets:
                rows.append(self.apply(x0, sets)); keys.append(('family', f))
        r2 = self.raw(np.vstack(rows)) if rows else np.array([])
        k2 = self.risk_of_raw(r2) if rows else np.array([], dtype=int)
        joint_risk = top[0]['risk_after'] if len(top) == 1 else None
        fam = {}
        for (kind, key), r, k in zip(keys, r2, k2):
            if kind == 'joint':
                joint_risk = int(k)
            elif kind == 'group':
                groups[key]['risk_after'] = int(k)
            else:
                fam[key] = (raw0 - float(r), int(k))
        dispersed = risk >= THRESHOLD and (joint_risk is None or joint_risk >= THRESHOLD)
        fam_best = sorted(fam.items(), key=lambda kv: (-kv[1][0], kv[0]))[0] if fam else None
        hard_only = bool(top) and all(u['fam'] == 'A' and is_hard(u['ngram']) for u in top)

        # line
        parts = [head]
        if loc:
            parts.append('위치: ' + loc['label'])
            res['fragments'].extend(loc['frags'])
        else:
            parts.append('위치: 특정 구간 없음')
        items = []
        if hard_only:
            parts.append('근거: 문자 패턴(설명 어려움)')
        elif not top:
            parts.append('근거: 뚜렷한 단일 근거 없음')
        else:
            done = set()
            for u in top:
                if u['uid'] in done:
                    continue
                g = next((g for g in groups if u in g['units']), None)
                if g:
                    s, e = g['span']
                    masked = any(s < se and ss < e for ss, se in sens)
                    frag = '***' if masked else clean(text[s:e]).replace(' ', '␠')
                    region = self.region_at(regions, s)
                    label = f'문자 조각 "{frag}"({region} 안)' if not masked else f'문자 조각 ***({region} 안)'
                    items.append((label, risk - g['risk_after']))
                    res['fragments'].append(frag)
                    done.update(w['uid'] for w in g['units'])
                else:
                    pl = places.get(u['uid'])
                    items.append((self.unit_label(u, pl), risk - u['risk_after']))
                    if u['fam'] == 'A':
                        res['fragments'].append('***' if pl and pl['masked'] else clean(u['ngram']))
                    done.add(u['uid'])
            parts.append('근거: ' + ' '.join(f'{CIRCLED[i]} {lab} −{d}' for i, (lab, d) in enumerate(items)))
            if len(top) >= 2:
                parts.append(f'{len(top)}개를 함께 빼면 {risk}→{joint_risk}')
        if dispersed and fam_best and not hard_only:
            parts.append(f'근거 분산: {FAMILY_NAME[fam_best[0]]} 전체를 빼면 {risk}→{fam_best[1][1]}')
        line = ' · '.join(parts)
        res.update(computed=True, raw=raw0, n_units=len(units), n_eligible=len(elig),
                   top3=[dict(uid=u['uid'], drop=round(u['drop'], 4), risk_after=u['risk_after']) for u in top],
                   items=[dict(label=l, delta=d) for l, d in items],
                   location=dict(label=loc['label'], drop=round(loc['drop'], 4), risk_after=loc['risk_after'], masked=loc['masked']) if loc else None,
                   joint_risk=joint_risk, dispersed=dispersed, family=dict(name=fam_best[0], risk_after=fam_best[1][1]) if fam_best else None,
                   hard_only=hard_only, masked=('***' in line), line=line)
        return res


def main():
    import argparse, resource
    ap = argparse.ArgumentParser()
    ap.add_argument('--all', action='store_true')
    ap.add_argument('--stats', action='store_true')
    a = ap.parse_args()
    ex = Explainer()
    times = []
    for raw_line in sys.stdin:
        raw_line = raw_line.rstrip('\n')
        if not raw_line.strip():
            continue
        method, _, uri = raw_line.partition(' ')
        t0 = time.perf_counter()
        r = ex.explain(method, uri, on_demand=a.all)
        times.append((time.perf_counter() - t0) * 1000)
        print(r['line'], flush=True)
    if a.stats:
        ts = np.array(times[1:] if len(times) > 1 else times)
        print(json.dumps(dict(n=len(times), ms_p50=round(float(np.percentile(ts, 50)), 2), ms_p95=round(float(np.percentile(ts, 95)), 2),
                              ms_max=round(float(ts.max()), 2), first_ms=round(times[0], 2) if times else None,
                              peak_rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1))), file=sys.stderr)


if __name__ == '__main__':
    main()
