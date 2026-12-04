"""AI 웹 위험도(실시간 연동 2단계) 전용 SPL과 판정. 네트워크 경로(queries.py)·MDR(queries_mdr.py)과 분리한다.

원칙(queries.py와 같음):
- 고정 SPL 골격 + 검증된 값만 넣는다. event_key는 KEY_PATTERN, 주소는 ipaddress로 검사한 뒤 `_q()`(json.dumps) 리터럴로 쓴다.
- 대상은 1단계 채점기가 적재한 `index=fiveeyes_ml sourcetype=fiveeyes:ml:webrisk` 하나뿐이다.
- 점수는 공격 가능성(참고용)이지 심각도가 아니다. 판정은 이 파일의 순수 함수가 하고, 화면은 label만 따른다.
- 설정(rules.yaml `ml`)은 인자 cfg로 받는다(schema, model_sha256, threshold, reference_min, pair_seconds,
  settle_seconds, pending_seconds, coverage_start). 이 파일은 설정을 직접 읽지 않는다.

짝짓기(E2, 11/24): 지금은 출발지 단위(SourcePairing) 하나다. "같은 출발지 ±window초 Suricata 경보"는 출발지 단위 추정이며
요청 단위 대조가 아니다. 요청 단위 방식이 정해지면 같은 꼴(name·version·unit·windows·query·classify)의 객체를 더한다.
"""
import ipaddress
import json
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

from .queries import EXTRACT, FW_FIELDS, INDEX_TERMS, NORMALIZE
from .tickets import KEY_PATTERN, epoch_to_kst

ML_INDEX = 'fiveeyes_ml'
ML_SOURCETYPE = 'fiveeyes:ml:webrisk'
WEB_INDEX = 'fiveeyes_web'
BASE = f'search index={ML_INDEX} sourcetype="{ML_SOURCETYPE}"'

MAX_KEYS = 50                 # 이벤트 화면 1장(PAGE=50)
MAX_PAIR_CLAUSES = 50         # 검색 B의 (출발지, 창) 절 상한. 넘는 행은 '확인 불가'
MAX_SUMMARY_SOURCES = 10      # ② 요약 검색 1회에 넣는 출발지 상한
EVIDENCE_ITEMS = 3            # 근거 최대 개수(1단계 D9)
EVIDENCE_CHARS = 30           # 근거 항목 하나의 최대 글자 수(넘으면 …)
REQUEST_CHARS = 60            # 제목·표의 요청(메서드 + 경로) 글자 수
SOURCE_RECENT = 20            # 같은 출발지 AI 기록: 38점 이상 최근 행 수
# soc_reader 한도와 같은 값(main.SPLUNK_MAX_*; 시험에서 같은지 확인). 검색이 한도에 걸리기 전에 여기서 '조회 범위 밖'으로 뺀다.
WINDOW_SECONDS = 14 * 86400
LOOKBACK_SECONDS = 30 * 86400
LOOKBACK_MARGIN_SECONDS = 60

# 레코드에서 읽는 필드(H2, 11/25 설치 세션 메모: 기록마다 27키). 기록의 유일 키는 record_key(index:_cd)이고 occurrence 필드는 없다.
# 쓰지 않는 event_time_kst·evidence_kinds·lag_s는 읽지 않는다. evidence는 spath로 따로 읽는다.
RECORD_FIELDS = ('event_key', 'record_key', 'cd', 'event_time', 'index_time', 'scored_at', 'src', 'host',
                 'method', 'path', 'path_truncated', 'query', 'query_truncated', 'status', 'risk', 'band', 'threshold',
                 'evidence', 'evidence_status', 'evidence_note', 'model_sha256', 'code_sha256', 'schema', 'run_id')
# H2: 값이 없으면 JSON null이다(parse_fail의 src·method·path·query·risk·band 등). Splunk(KV_MODE=json)가 null 필드를 빼는지
# 'null' 글자로 주는지는 실데이터(H8)로 본다. 어느 쪽이든 없음(None)으로 읽는다.
NULLABLE_FIELDS = ('host', 'src', 'method', 'path', 'query', 'risk', 'band', 'evidence_note')

# label → 갈래. ①은 suspect_unpaired 하나, ②는 suspect_paired 하나다. 그 밖은 갈래 없음.
LABELS = ('not_covered', 'out_of_range', 'pending_score', 'no_record', 'format_mismatch', 'parse_fail', 'model_mismatch',
          'low', 'ref', 'suspect_pending', 'suspect_unknown', 'suspect_paired', 'suspect_unpaired')
BRANCH = {'suspect_unpaired': 'unpaired', 'suspect_paired': 'paired'}
IDS_STATES = ('none', 'found', 'pending', 'unknown')


def _q(value):
    return json.dumps(str(value), ensure_ascii=False)


# ---- 입력 검사 -------------------------------------------------------------------------------------------------

def parse_web_key(key):
    """웹 event_key만 받는다. (key, 초) 또는 ValueError."""
    match = KEY_PATTERN.fullmatch(str(key))
    if not match or match.group(1) != WEB_INDEX:
        raise ValueError('fiveeyes_web event_key가 아닙니다')
    return str(key), int(match.group(2))


def clean_ip(value):
    """검색문에 넣을 주소. IPv4·IPv6만, 정규화한 문자열. 아니면 None."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def clean_text(value, limit=None):
    """화면·보고서용 글자. 제어·서식·방향 문자(Unicode C*)를 지우고, limit자를 넘으면 limit자 + '…'.

    Python 문자열은 코드 포인트 단위라 이모지(서로게이트 쌍)가 반으로 잘리지 않는다."""
    if value is None:
        return ''
    text = ''.join(ch for ch in str(value) if not unicodedata.category(ch).startswith('C'))
    if limit is not None and len(text) > limit:
        return text[:limit] + '…'
    return text


def evidence_items(value):
    """근거 목록: 최대 3개, 항목마다 30자. Splunk 다중값(list)·단일값(str)·JSON 문자열 모두 받는다."""
    if value is None or value == '':
        return []
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith('['):
            try:
                value = json.loads(stripped)
            except ValueError:
                value = [value]
        else:
            value = [value]
    if not isinstance(value, (list, tuple)):
        value = [value]
    items = [clean_text(v, EVIDENCE_CHARS) for v in value]
    return [v for v in items if v][:EVIDENCE_ITEMS]


# ---- 조회 계획(검색 전에 거르는 것) ----------------------------------------------------------------------------

def plan_lookup(parsed, now, cfg):
    """parsed: [(key, 초)]. 검색할 키 {key: 초}와 검색 없이 정해진 label {key: label}로 나눈다.

    순서(둘 다 맞으면 앞의 것): 30일 한도 → out_of_range(F10), coverage_start(채점 시작, T0) 전 → not_covered(F7),
    남은 키 중 가장 최근 키보다 14일 넘게 이르면 → out_of_range(F10). 검색 1회의 기간 한도를 지킨다."""
    search, skipped = {}, {}
    coverage = getattr(cfg, 'coverage_start', None)
    candidates = []
    for key, second in parsed:
        if second < now - LOOKBACK_SECONDS + LOOKBACK_MARGIN_SECONDS:
            skipped[key] = 'out_of_range'
        elif coverage is not None and second < coverage:
            skipped[key] = 'not_covered'
        else:
            candidates.append((key, second))
    if candidates:
        newest = max(second for _, second in candidates)
        for key, second in candidates:
            if newest + 1 - second > WINDOW_SECONDS:
                skipped[key] = 'out_of_range'
            else:
                search[key] = second
    return search, skipped


# ---- 검색 A: fiveeyes_ml 레코드 ------------------------------------------------------------------------------

def record_query(search_keys):
    """search_keys: {key: 초}(검사된 값). 키마다 그 초만 읽는다(근거 재확인 evidence_query와 같은 꼴). 검색 기간은
    min(초) ~ max(초)+1. 같은 event_key의 기록이 여러 개면 가장 늦게 채점된 것 하나(같은 원문이라 점수도 같다).
    기록의 유일 키는 record_key다(H2). event_key가 겹치는 것은 같은 초에 같은 원문이 두 번 온 경우뿐이고, 화면도 둘을 가르지 못한다."""
    seconds = sorted(set(search_keys.values()))
    clauses = ' OR '.join(f'(earliest={s} latest={s + 1})' for s in seconds)
    keys = ','.join(_q(k) for k in sorted(search_keys))
    fields = ' '.join(f for f in RECORD_FIELDS if f != 'evidence')
    return (f'{BASE} ({clauses}) | where in(event_key,{keys})'
            ' | spath output=evidence path=evidence{}'
            ' | sort 0 -scored_at | dedup event_key'
            f' | head {len(search_keys) + 1} | table {fields} evidence')


def record_window(search_keys):
    seconds = search_keys.values()
    return min(seconds), max(seconds) + 1


def _int(value):
    if value is None or value == '' or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return int(number) if number == int(number) else None


def _float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _first(value):
    """Splunk가 다중값으로 돌려준 단일 필드(드묾)는 첫 값만."""
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def normalize_record(row):
    """검색 A 한 행 → 판정에 쓰는 dict(형식은 아직 검사하지 않음)."""
    record = {f: _first(row.get(f)) for f in RECORD_FIELDS if f != 'evidence'}
    for field in NULLABLE_FIELDS:
        if record.get(field) == 'null':
            record[field] = None
    record['evidence'] = row.get('evidence')
    return record


def band_of(risk, cfg):
    if risk >= cfg.threshold:
        return 'suspect'
    if risk >= cfg.reference_min:
        return 'ref'
    return 'low'


# ---- 짝짓기: 같은 출발지 ±window초 Suricata 경보(검색 B) -------------------------------------------------------

@dataclass(frozen=True)
class SourcePairing:
    """출발지 단위 짝짓기(E2 전까지의 방식). 웹 로그에 출발 포트가 없어 요청 하나와 경보 하나를 맞출 수 없다."""
    window: int = 60
    settle: int = 30
    name = 'source'
    unit = 'source'

    @property
    def version(self):
        return f'source-{self.window}-v1'

    def due(self, event_time, now):
        """Suricata 색인 지연에 settle초 여유를 둔 뒤에만 확인한다. 그 전은 '확인 중'."""
        return now >= event_time + self.window + self.settle

    def windows(self, targets):
        """targets: [(src, t)] → 출발지별로 [t−window, t+window+1) 창을 합친 [(src, earliest, latest)]. 최근 창 먼저."""
        merged = []
        for src in sorted({s for s, _ in targets}):
            spans = sorted((t - self.window, t + self.window + 1) for s, t in targets if s == src)
            current = list(spans[0])
            for start, end in spans[1:]:
                if start <= current[1]:
                    current[1] = max(current[1], end)
                else:
                    merged.append((src, current[0], current[1]))
                    current = [start, end]
            merged.append((src, current[0], current[1]))
        return sorted(merged, key=lambda w: (-w[2], w[0]))

    def query(self, windows):
        """Suricata만(Snort는 11/12 중지, rules.yaml snort_stopped), SID 있는 경보만, 시스템 트래픽 제외.
        응답 기반 경보(ids_scope=server_response, 출발지=Victim)는 상대 주소로 센다(E1)."""
        clauses = ' OR '.join(f'(earliest={a} latest={b} {_q(src)})' for src, a, b in windows)
        sources = ','.join(_q(s) for s in sorted({src for src, _, _ in windows}))
        return ('search index=fiveeyes_ids sourcetype="suricata:syslog" (' + clauses + ')'
                + EXTRACT + FW_FIELDS + NORMALIZE
                + ' | where engine="suricata" AND isnotnull(sid) AND isnull(system_rule)'
                + ' | eval pair_src=if(ids_scope="server_response",n_dst,n_src)'
                + f' | where in(pair_src,{sources})'
                + ' | eval sec=floor(_time) | stats count by pair_src sec')

    @staticmethod
    def search_range(windows):
        return min(a for _, a, _ in windows), max(b for _, _, b in windows)

    def classify(self, src, event_time, rows):
        """rows: 검색 B 결과 [{pair_src, sec, count}]. |sec − t| ≤ window인 경보 수."""
        count = 0
        for row in rows:
            if row.get('pair_src') != src:
                continue
            sec, n = _int(row.get('sec')), _int(row.get('count'))
            if sec is not None and n is not None and abs(sec - event_time) <= self.window:
                count += n
        return {'state': 'found' if count else 'none', 'count': count, 'unit': self.unit}


def pairing_from(cfg):
    if getattr(cfg, 'pairing', 'source') != 'source':
        raise ValueError('지원하지 않는 짝짓기 방식')
    return SourcePairing(window=cfg.pair_seconds, settle=cfg.settle_seconds)


# ---- 판정 ----------------------------------------------------------------------------------------------------

def record_check(record, cfg):
    """형식·모델 검사와 점수 구간. 반환 (label, risk). label은 format_mismatch/parse_fail/model_mismatch/low/ref/suspect."""
    if record.get('schema') != cfg.schema or record.get('status') not in ('scored', 'parse_fail'):
        return 'format_mismatch', None
    risk = _int(record.get('risk'))
    if record.get('status') == 'parse_fail' or record.get('risk') in (None, ''):
        return 'parse_fail', None
    if risk is None or not 0 <= risk <= 100:
        return 'format_mismatch', None
    if not cfg.model_sha256 or record.get('model_sha256') != cfg.model_sha256 or _int(record.get('threshold')) != cfg.threshold:
        return 'model_mismatch', risk
    band = band_of(risk, cfg)
    if record.get('band') != band:
        return 'format_mismatch', None
    return band, risk


def pair_targets(records, now, cfg, pairing):
    """검색 B에 넣을 레코드. 38점 이상·모델 일치·확인 시각이 된 것만. {key: (src, t)}와 아직 이른 키 집합."""
    targets, early = {}, set()
    for key, record in records.items():
        band, _ = record_check(record, cfg)
        if band != 'suspect':
            continue
        t = _int(record.get('event_time'))
        src = clean_ip(record.get('src'))
        if t is None or src is None:
            continue
        if pairing.due(t, now):
            targets[key] = (src, t)
        else:
            early.add(key)
    return targets, early


def limit_windows(pairing, targets):
    """절 상한(50)을 넘으면 최근 창만 남긴다. 남은 창 목록과 창에 들지 못한 키 집합."""
    windows = pairing.windows(list(targets.values()))
    kept = windows[:MAX_PAIR_CLAUSES]
    covered = set()
    for key, (src, t) in targets.items():
        if any(src == s and a <= t - pairing.window and t + pairing.window + 1 <= b for s, a, b in kept):
            covered.add(key)
    return kept, set(targets) - covered


def label_for(key, second, record, ids, now, cfg):
    """한 키의 최종 label. ids: None(검색 B 대상 아님) 또는 {'state','count','unit'}."""
    if record is None:
        return 'pending_score' if now - second <= cfg.pending_seconds else 'no_record'
    band, _ = record_check(record, cfg)
    if band != 'suspect':
        return band
    state = (ids or {}).get('state', 'unknown')
    return {'pending': 'suspect_pending', 'unknown': 'suspect_unknown', 'found': 'suspect_paired', 'none': 'suspect_unpaired'}[state]


def item_for(key, second, record, ids, now, cfg, checked_at=None):
    """API 응답 한 칸. 점수·근거는 레코드 값, 글자는 정리해서(제어 문자 제거, 30자) 내보낸다."""
    label = label_for(key, second, record, ids, now, cfg)
    item = {'label': label, 'branch': BRANCH.get(label)}
    if record is None:
        return item
    band, risk = record_check(record, cfg)
    item.update(
        risk=risk if label != 'format_mismatch' else None,
        band=band if band in ('suspect', 'ref', 'low') else None,
        model_ok=label not in ('model_mismatch', 'format_mismatch'),
        model_short=clean_text(record.get('model_sha256'))[:8],
        code_short=clean_text(record.get('code_sha256'))[:8],
        scored_at=_float(record.get('scored_at')),
        event_time=_int(record.get('event_time')),
        src=clean_ip(record.get('src')),
        request=clean_text(f"{record.get('method') or ''} {record.get('path') or ''}".strip(), REQUEST_CHARS),
    )
    if label in ('format_mismatch', 'parse_fail'):
        return item
    item['evidence'] = evidence_items(record.get('evidence')) if band == 'suspect' else []
    item['evidence_status'] = clean_text(record.get('evidence_status'), 20) or None
    if band == 'suspect' and ids is not None:
        item['ids'] = dict(ids, checked_at=checked_at)
    return item


def assemble(parsed, records, ids_rows, now, cfg, pairing, skipped=None, overflow=(), early=(), checked_at=None):
    """화면이 보낸 키 순서대로 칸을 만든다.

    records: {key: normalize_record}. ids_rows: 검색 B 결과(list), 검색 안 함(None), 실패('error').
    overflow: 절 상한으로 검색 B에서 빠진 키. early: 아직 확인 시각이 안 된 키."""
    skipped = skipped or {}
    items = {}
    for key, second in parsed:
        if key in skipped:
            items[key] = {'label': skipped[key], 'branch': None}
            continue
        record = records.get(key)
        ids = None
        if record is not None and record_check(record, cfg)[0] == 'suspect':
            if key in early:
                ids = {'state': 'pending', 'count': None, 'unit': pairing.unit}
            elif key in overflow or ids_rows == 'error' or ids_rows is None:
                ids = {'state': 'unknown', 'count': None, 'unit': pairing.unit}
            else:
                t = _int(record.get('event_time'))
                src = clean_ip(record.get('src'))
                ids = pairing.classify(src, t, ids_rows) if t is not None and src else {'state': 'unknown', 'count': None, 'unit': pairing.unit}
        items[key] = item_for(key, second, record, ids, now, cfg, checked_at)
    return items


# ---- ② 요약과 같은 출발지 AI 기록 -----------------------------------------------------------------------------

def _model_terms(cfg):
    return f'schema={_q(cfg.schema)} model_sha256={_q(cfg.model_sha256)} status="scored"'


def summary_query(spans, cfg):
    """spans: [(src, earliest, latest)](검사된 주소). 출발지마다 기간 안의 38점 이상 기록 수. 모델이 다른 기록은 세지 않는다(E9).
    검색 1회. 결과는 출발지별 1행."""
    clauses = ' OR '.join(f'(src={_q(src)} earliest={a} latest={b})' for src, a, b in spans)
    return (f'{BASE} ({clauses}) {_model_terms(cfg)} | where risk>={int(cfg.threshold)}'
            ' | stats count by src')


def source_condition(sources):
    """[(주소, 끝 시각 또는 None)] → where 식 하나. 끝 시각이 있으면(공격자의 옛 주소) 그 시각까지의 기록만 그 주소로 본다
    (settings_rules.classify_source와 같은 규칙). 주소는 설정에서 온 값이고 _q() 리터럴로만 들어간다."""
    parts = [f'src={_q(ip)}' if until is None else f'(src={_q(ip)} AND _time<={int(until)})' for ip, until in sources]
    return ' OR '.join(parts) or 'false()'


def kpi_query(cfg, include=None, exclude=None):
    """Dashboard AI 의심 요청 칸(2026-12-04): 기간 안의 38점 이상 기록 수(count)와 그 기록을 보낸 출발지 수(sources), 검색 1회.
    ② 요약 줄과 같은 조건(현재 모델로 채점된 기록만, risk>=문턱)이다. include: 그 공격자의 주소만, exclude: 공격자 주소를 뺀 나머지
    (공격자 필터 '기타')."""
    spl = f'{BASE} {_model_terms(cfg)} | where risk>={int(cfg.threshold)}'
    if include is not None:
        spl += f' | where {source_condition(include)}'
    if exclude:
        spl += f' | where NOT ({source_condition(exclude)})'
    return spl + ' | stats count, dc(src) as sources'


def suspect_condition(cfg, include=None, exclude=None):
    """AI 의심 요청 칸(kpi_query)과 같은 기록 조건을 where 식 하나로: risk>=문턱, 공격자 include(그 주소만)·exclude(그 주소를 뺀 나머지)."""
    cond = f'risk>={int(cfg.threshold)}'
    if include is not None:
        cond += f' AND ({source_condition(include)})'
    if exclude:
        cond += f' AND NOT ({source_condition(exclude)})'
    return cond


def suspect_web_base(cfg, include=None, exclude=None):
    """이벤트 탐색의 'AI 위험도 문턱 이상' 조건(2026-12-04): 웹 요청 중 AI 의심 요청 칸이 세는 기록(현재 모델로 채점,
    risk>=문턱, 같은 공격자 조건)이 있는 것만 남기는 검색 머리. event_query의 base로 쓴다.

    웹 이벤트와 그 기록을 한 검색으로 읽고 키로 잇는다(하위 검색이 아니라 결과 수 한도가 따로 없다). 웹 행의 키는
    tickets.make_event_key와 같은 규칙(v1.<index>.<초>.<sha256(_raw)>)이고, 기록의 event_key는 채점기가 같은 규칙으로 쓴 것이다.
    기록의 _time은 그 웹 요청의 시각이라 둘은 같은 기간에 든다. 남는 행은 웹 원문 그대로이고 기록 행은 남지 않는다."""
    web = INDEX_TERMS[WEB_INDEX]
    return (f'search {web} OR (index={ML_INDEX} sourcetype={_q(ML_SOURCETYPE)} {_model_terms(cfg)})'
            f' | eval ai_key=if(index={_q(WEB_INDEX)},"v1.{WEB_INDEX}.".floor(_time).".".sha256(_raw),event_key)'
            f' | where index={_q(WEB_INDEX)} OR ({suspect_condition(cfg, include, exclude)})'
            f' | eventstats count(eval(index={_q(ML_INDEX)})) as ai_hits by ai_key'
            f' | where index={_q(WEB_INDEX)} AND ai_hits>0 | fields - ai_key ai_hits')


# ---- Dashboard AI 의심 요청 칸의 '미탐 의심' 수(2026-12-04) ----------------------------------------------------------
# 칸이 세는 기록(kpi_query와 같은 조건) 하나하나를 이벤트 탐색 '유형' 칸과 같은 절차로 판정한다: normalize_record → plan_lookup
# → pair_targets → 검색 B(SourcePairing.query, 창은 출발지마다 하나: source_spans) → assemble → label. 새 기준을 만들지 않는다. 'suspect_unpaired'
# (미탐 의심(경보 없는 출발지))만 센다. 확인 시각 전(suspect_pending)·검색 B 실패나 상한 밖(suspect_unknown)은 세지 않는다.
KPI_ROWS_LIMIT = 5000         # 기록이 이보다 많으면 판정하지 않는다(수는 '—')
KPI_PAIR_SEARCHES = 4         # 검색 B를 50절씩 최대 4번(출발지 200개, source_spans). 넘는 출발지의 기록은 '확인 불가'
KPI_RECORD_FIELDS = ('event_key', 'event_time', 'scored_at', 'src', 'schema', 'status', 'risk', 'band', 'threshold', 'model_sha256')


def kpi_records_query(cfg, include=None, exclude=None):
    """칸이 세는 기록 그대로(현재 모델로 채점, risk>=문턱, 같은 공격자 조건)의 판정용 열. 같은 event_key는 가장 늦게 채점된
    것 하나(검색 A와 같음). 판정에 쓰는 열만 받는다(경로·쿼리·근거는 받지 않는다)."""
    return (f'{BASE} {_model_terms(cfg)} | where {suspect_condition(cfg, include, exclude)}'
            f' | sort 0 -scored_at | dedup event_key | head {KPI_ROWS_LIMIT + 1} | table {" ".join(KPI_RECORD_FIELDS)}')


def kpi_parsed(records):
    """{event_key: record} → plan_lookup·assemble에 넣는 [(key, 초)]. 웹 event_key가 아닌 기록은 뺀다."""
    parsed = []
    for key in sorted(records):
        try:
            parsed.append(parse_web_key(key))
        except ValueError:
            continue
    return parsed


def source_spans(pairing, targets, limit=MAX_PAIR_CLAUSES * KPI_PAIR_SEARCHES):
    """칸용 검색 B 창: 출발지마다 [가장 이른 요청 − window, 가장 늦은 요청 + window + 1) 하나. 판정(SourcePairing.classify:
    같은 출발지, |경보 초 − 요청 초| ≤ window)은 요청마다 창을 둘 때(limit_windows)와 같다: 그 창들을 모두 덮고, 창 밖 경보는
    어차피 세지 않는다. 창 수가 출발지 수라 기록이 흩어져 있어도 상한에 걸리지 않는다. 상한을 넘는 출발지의 기록은 '확인 불가'."""
    times = {}
    for src, t in targets.values():
        times.setdefault(src, []).append(t)
    spans = sorted(((src, min(ts) - pairing.window, max(ts) + pairing.window + 1) for src, ts in times.items()), key=lambda w: (-w[2], w[0]))
    kept = spans[:limit]
    covered = {src for src, _, _ in kept}
    return kept, {key for key, (src, _) in targets.items() if src not in covered}


def chunk_windows(windows, size=MAX_PAIR_CLAUSES):
    return [windows[i:i + size] for i in range(0, len(windows), size)]


def label_counts(items):
    """assemble 결과 → 칸에 쓰는 수. unpaired: 미탐 의심(경보 없는 출발지), unpaired_pending: 확인 중(경보 색인 대기),
    unpaired_unknown: 확인 불가(검색 B 상한 밖·실패)."""
    labels = [item.get('label') for item in items.values()]
    return dict(unpaired=labels.count('suspect_unpaired'), unpaired_pending=labels.count('suspect_pending'),
                unpaired_unknown=labels.count('suspect_unknown'))


def summary_range(spans):
    return min(a for _, a, _ in spans), max(b for _, _, b in spans)


def source_events(src, earliest, latest, cfg, exclude=()):
    """같은 출발지 AI 기록의 건수와 표가 함께 쓰는 줄: 출발지·기간, 뺄 기록, 구간(bucket), 이벤트 하나에 기록 하나.

    BASE가 'search '로 시작하므로 append 안에서도 이 글을 그대로 쓴다. 앞에 search를 한 번 더 쓰면 그 낱말이 검색어가 되어
    본문에 'search'가 든 기록만 남는다(건수는 1인데 표가 0행이던 원인). exclude는 지금 보고 있는 기록의 event_key(검사된 값)다.
    같은 이벤트의 기록이 여럿이면 가장 늦게 채점된 것 하나만 센다(검색 A와 같음). event_key가 없는 기록도 건수에는 남는다."""
    spl = f'{BASE} src={_q(src)} earliest={int(earliest)} latest={int(latest)}'
    if exclude:
        spl += ' | where isnull(event_key) OR NOT in(event_key,' + ','.join(_q(key) for key in exclude) + ')'
    return (f'{spl} | eval bucket=case(status!="scored" OR schema!={_q(cfg.schema)},"unscored",'
            f'model_sha256!={_q(cfg.model_sha256)} OR threshold!={int(cfg.threshold)},"model_mismatch",'
            f'risk>={int(cfg.threshold)},"suspect",risk>={int(cfg.reference_min)},"ref",true(),"low")'
            ' | sort 0 -scored_at | dedup event_key keepempty=true')


def source_query(src, earliest, latest, cfg, exclude=()):
    """같은 출발지 AI 기록(E11): 구간별 건수 + 38점 이상 최근 20행. 검색 1회(append 포함). 짝짓기는 하지 않는다.
    건수와 표는 같은 줄(source_events)에서 나온다: 표는 그중 bucket="suspect"의 최근 행이라, 20행을 넘지 않으면 그 건수와 같다."""
    events = source_events(src, earliest, latest, cfg, exclude)
    fields = 'event_key event_time method path risk band model_sha256 threshold schema status evidence_status'
    return (f'{events} | stats count by bucket | eval row_type="count"'
            f' | append [{events} | where bucket="suspect" | sort 0 -_time | head {SOURCE_RECENT}'
            f' | spath output=evidence path=evidence{{}} | eval row_type="recent" | table row_type {fields} evidence]')


# ---- 티켓 스냅숏(ticket_ai_scores, 마이그레이션 0004) -------------------------------------------------------------

# 저장하는 label(0004 CHECK와 같음). 모델·형식이 맞지 않거나 기록이 없는 칸은 저장하지 않는다.
SNAPSHOT_LABELS = ('suspect_unpaired', 'suspect_paired', 'suspect_pending', 'suspect_unknown', 'ref', 'low')
PATH_CHARS = 512              # 1단계 D10: 경로 512자
QUERY_CHARS = 2000            # 쿼리 2,000자
# 채점기(H2 3절, record.py)와 같은 목록: 파라미터 이름에 들어가면(부분 일치) 값을 ***로. 채점기가 이미 가리지만 대시보드도 한 번 더 가린다(X8).
SENSITIVE_NAMES = ('password', 'passwd', 'pwd', 'token', 'key', 'secret', 'session', 'auth', 'otp')


def mask_query(query):
    """name=value&...에서 민감 이름의 값을 ***로. 이름은 채점기처럼 URL 디코딩을 2번까지 한 뒤 소문자로 본다(H2 3절).
    =이 없는 파라미터는 그대로, 이미 ***면 그대로(두 번 가려도 같음)."""
    parts = []
    for part in str(query or '').split('&'):
        name, sep, _ = part.partition('=')
        if sep and any(word in unquote(unquote(name)).lower() for word in SENSITIVE_NAMES):
            part = f'{name}=***'
        parts.append(part)
    return '&'.join(parts)


def _kst(epoch):
    return epoch_to_kst(epoch) if epoch is not None else None


def snapshot_score(key, second, item, record, pairing):
    """티켓에 남길 점수 한 줄. 서버가 fiveeyes_ml에서 다시 읽은 레코드와 그때 판정(item)으로만 만든다.
    저장할 label이 아니면 None. 짝짓기 방식이 나중에 바뀌어도 이 값은 다시 계산하지 않는다(P11)."""
    if record is None or item.get('label') not in SNAPSHOT_LABELS:
        return None
    ids = item.get('ids') or {}
    return dict(event_key=key, event_time=epoch_to_kst(second), record_key=clean_text(record.get('record_key'))[:200] or None,
                src=item.get('src'), method=clean_text(record.get('method'))[:16] or None,
                path=clean_text(record.get('path'))[:PATH_CHARS], query=mask_query(clean_text(record.get('query')))[:QUERY_CHARS],
                risk=item['risk'], band=item['band'], label=item['label'], threshold=_int(record.get('threshold')),
                evidence_json=json.dumps(item.get('evidence') or [], ensure_ascii=False), evidence_status=item.get('evidence_status'),
                ids_state=ids.get('state'), ids_count=ids.get('count'), ids_unit=ids.get('unit'), ids_checked_at=_kst(ids.get('checked_at')),
                pairing_version=pairing.version, model_sha256=clean_text(record.get('model_sha256'))[:64],
                code_sha256=clean_text(record.get('code_sha256'))[:64] or None, scored_at=_kst(item.get('scored_at')))
