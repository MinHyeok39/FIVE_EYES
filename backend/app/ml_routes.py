"""AI 웹 위험도(실시간 연동 2단계) 전용 API `/api/ml/*`. MDR 경로처럼 네트워크 집계와 분리하고, 공용 search()/cached()만 다시 쓴다.

- 이벤트 목록 API(/api/events)는 바꾸지 않는다. 화면이 따로 요청하므로 AI 쪽이 실패해도 이벤트 목록은 그대로다.
- AI 검색은 전용 세마포어 1칸(F9)을 먼저 잡고 공용 gate(3칸) 안에서 돈다. 이벤트·경보 검색이 AI 때문에 밀리지 않는다.
- 설정은 get_cfg()로 받는다(rules.yaml ml). enabled=false면 Splunk를 읽는 경로는 404 ml_disabled(F8: 저장된 스냅숏·후보는 남음).
- DEMO 모드에서는 Splunk를 부르지 않는다.
"""
import asyncio
import csv
import io
import logging
import time
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi import Path as PathParam

from . import queries_ml as q
from . import ticket_labels as labels
from .tickets import AI_CANDIDATE_MAX as AI_CANDIDATE_LIMIT, TicketError
from .settings_rules import OTHER, RULES

log = logging.getLogger('five_eyes')

ml_gate = asyncio.Semaphore(1)
# main.SECONDS와 같은 값(시험에서 확인). 같은 출발지 AI 기록(E11)은 24h·7d만.
SOURCE_RANGES = {'24h': 86400, '7d': 604800}
TICKET_ID_PATTERN = r'^FE-\d{8}-\d{3,6}$'
SUMMARY_GRACE_SECONDS = 60
NOTES = ['AI 위험도는 공격 가능성 점수(참고용)이며 심각도가 아닙니다.',
         '미탐 의심(경보 없는 출발지)·경보 출발지의 AI 고위험은 출발지 단위 추정이며 요청 단위 대조가 아닙니다.']


# AI 후보 CSV(E4, E13 전달용). 원본 로그 열은 없다(X9). 담당자 이름·티켓 제목처럼 사람이 쓴 글도 싣지 않는다.
CANDIDATE_COLUMNS = ('ticket_id', 'verdict', 'status', 'event_time', 'src', 'method', 'path', 'query', 'risk', 'label', 'evidence',
                     'ids_state', 'ids_count', 'ids_unit', 'pairing_version', 'model_sha256', 'code_sha256', 'scored_at', 'attached_at', 'event_key')
FORMULA_START = ('=', '+', '-', '@', '\t', '\r')


def csv_cell(value):
    """스프레드시트가 수식으로 읽을 칸은 앞에 '를 붙인다(X9)."""
    if value is None:
        return ''
    text = ' · '.join(value) if isinstance(value, list) else str(value)
    return "'" + text if text.startswith(FORMULA_START) else text


def candidates_csv(rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator='\r\n')
    writer.writerow(CANDIDATE_COLUMNS)
    for row in rows:
        writer.writerow([csv_cell(row.get(name)) for name in CANDIDATE_COLUMNS])
    return '\ufeff' + out.getvalue()  # BOM: 한글이 엑셀에서 깨지지 않게


def candidate_view(row):
    """화면용 한 행. 모델은 앞 8자만."""
    keep = ('ticket_id', 'title', 'status', 'verdict', 'assignee', 'updated_at', 'event_key', 'event_time', 'src', 'method', 'path', 'query',
            'risk', 'band', 'label', 'evidence', 'evidence_status', 'ids_state', 'ids_count', 'ids_unit', 'pairing_version', 'scored_at', 'attached_at')
    view = {name: row.get(name) for name in keep}
    view.update(status_label=labels.STATUS.get(row['status']), verdict_label=labels.VERDICT.get(row['verdict']),
                label_text=labels.AI_LABEL.get(row['label']), model_short=(row.get('model_sha256') or '')[:8],
                event_time_epoch=_epoch(row.get('event_time')))
    return view


def _disabled():
    return TicketError(404, 'AI 위험도 표시가 꺼져 있습니다', 'ml_disabled')


def meta_of(cfg, demo):
    pairing = q.pairing_from(cfg)
    return dict(enabled=bool(cfg.enabled), mode='demo' if demo else 'live', schema=cfg.schema, threshold=cfg.threshold,
                reference_min=cfg.reference_min, pair_seconds=cfg.pair_seconds, settle_seconds=cfg.settle_seconds,
                pending_seconds=cfg.pending_seconds, coverage_start=cfg.coverage_start,
                model_short=(cfg.model_sha256 or '')[:8] or None,
                pairing=dict(name=pairing.name, version=pairing.version, unit=pairing.unit))


def parse_keys(raw):
    keys = list(dict.fromkeys(k for k in (raw or '').split(',') if k))
    if not keys or len(keys) > q.MAX_KEYS:
        raise HTTPException(422, f'event_key는 1~{q.MAX_KEYS}개여야 합니다')
    try:
        return [q.parse_web_key(k) for k in keys]
    except ValueError:
        raise HTTPException(422, '허용되지 않은 event_key입니다 (fiveeyes_web만)')


def parse_exclude(raw):
    """같은 출발지 AI 기록에서 뺄, 지금 보고 있는 기록의 event_key들. 없어도 된다. 정렬해 돌려준다(캐시 키가 순서에 흔들리지 않게)."""
    keys = list(dict.fromkeys(k for k in (raw or '').split(',') if k))
    if len(keys) > q.MAX_KEYS:
        raise HTTPException(422, f'뺄 event_key는 {q.MAX_KEYS}개까지입니다')
    try:
        return tuple(sorted(q.parse_web_key(k)[0] for k in keys))
    except ValueError:
        raise HTTPException(422, '허용되지 않은 event_key입니다 (fiveeyes_web만)')


def parse_sources(raw):
    values = [v for v in (raw or '').split(',') if v.strip()]
    sources = [q.clean_ip(v) for v in values]
    if not sources or len(sources) > q.MAX_SUMMARY_SOURCES or None in sources:
        raise HTTPException(422, f'출발지 주소는 1~{q.MAX_SUMMARY_SOURCES}개(IPv4·IPv6)여야 합니다')
    return list(dict.fromkeys(sources))


def _epoch(text):
    try:
        return int(datetime.fromisoformat(str(text)).timestamp())
    except (TypeError, ValueError):
        return None


def ticket_spans(detail, window):
    """IDS 근거가 있는 티켓: 근거 이벤트의 출발지마다 (출발지, 첫 근거 − window, 마지막 근거 + window + 1).
    응답 기반 경보는 화면이 보여 주는 대로 상대(actor) 주소로 센다."""
    times = {}
    for event in detail.get('events') or ():
        if event.get('index') != 'fiveeyes_ids':  # TicketStore.get()은 event_index를 index로 바꿔 돌려준다
            continue
        actor = (event.get('detail') or {}).get('actor') or {}
        src = q.clean_ip(actor.get('ip') or event.get('src'))
        t = _epoch(event.get('event_time'))
        if src and t is not None:
            times.setdefault(src, []).append(t)
    spans = [(src, min(ts) - window, max(ts) + window + 1) for src, ts in sorted(times.items())]
    return spans[:q.MAX_SUMMARY_SOURCES]


def attacker_sources(attacker_id):
    """대시보드 공격자 필터 → (include, exclude) 주소 목록. 값은 [(주소, 끝 시각 또는 None)].
    공격자 하나: 그 공격자의 지금 주소와 옛 주소(끝 시각까지)만. '기타': 모든 공격자의 주소를 뺀 나머지. 필터 없음: 둘 다 None.
    값 검사는 main.make_filters가 이미 했다."""
    own = lambda a: [(a.ip, None)] + [(ip, until) for ip, until, _ in a.past_ips]
    if not attacker_id:
        return None, None
    if attacker_id == OTHER:
        return None, [s for a in RULES.attackers for s in own(a)]
    return own(RULES.attacker(attacker_id)), None


def create_router(analyst, search, cached, get_cfg, is_demo, get_tickets, now=time.time, view_params=None):
    """search·cached·analyst는 main의 공용 함수. get_tickets는 티켓 저장소(없으면 503을 내는 함수).
    view_params(main의 기간·필터 의존성)를 주면 Dashboard 칸용 /api/ml/kpi도 둔다."""
    router = APIRouter()

    guarded, lookup = make_lookup(search, cached, now)

    def live_cfg():
        cfg = get_cfg()
        if not cfg.enabled:
            raise _disabled()
        return cfg

    @router.get('/api/ml/meta', dependencies=[Depends(analyst)])
    def ml_meta():
        """Splunk를 읽지 않는다. 화면이 열·메뉴를 켤지와 문구의 숫자를 정한다."""
        return meta_of(get_cfg(), is_demo())

    @router.get('/api/ml/web-risk', dependencies=[Depends(analyst)])
    async def web_risk(keys: str = Query(..., max_length=6000)):
        if is_demo():
            return dict(mode='demo', items={})
        cfg = live_cfg()
        parsed = parse_keys(keys)
        at = int(now())
        items, pairing, _ = await lookup(parsed, cfg, at)
        return dict(mode='live', generated_at=at, pairing=dict(name=pairing.name, version=pairing.version, unit=pairing.unit),
                    items=items, notes=NOTES)

    async def summary(spans, cfg):
        a, b = q.summary_range(spans)
        result = await cached(('ml-sum', tuple(spans)), lambda: guarded(q.summary_query(spans, cfg), a, b))
        counts = {src: 0 for src, _, _ in spans}
        for row in result['rows']:
            src = q.clean_ip(row.get('src'))
            if src in counts:
                counts[src] = int(float(row.get('count') or 0))
        return dict(mode='live', counts=counts, spans=[dict(src=s, earliest=x, latest=y) for s, x, y in spans],
                    threshold=cfg.threshold, checked_at=result['at'])

    @router.get('/api/ml/source-summary', dependencies=[Depends(analyst)])
    async def source_summary(src: str = Query(..., max_length=500), earliest: int = Query(...), latest: int = Query(...)):
        """② 요약 줄(공격자 화면). 출발지 여러 개를 검색 1회로. 기간은 분 단위로 넓혀 60초 캐시가 맞게 한다."""
        if is_demo():
            return dict(mode='demo', counts={})
        cfg = live_cfg()
        sources = parse_sources(src)
        at = int(now())
        a, b = earliest // 60 * 60, -(-latest // 60) * 60
        if b <= a or b > at + SUMMARY_GRACE_SECONDS + 60:
            raise HTTPException(422, '기간이 올바르지 않습니다')
        return await summary([(s, a, b) for s in sources], cfg)

    @router.get('/api/ml/tickets/{ticket_id}/source-summary', dependencies=[Depends(analyst)])
    async def ticket_source_summary(ticket_id: str = PathParam(..., pattern=TICKET_ID_PATTERN)):
        """② 요약 줄(IDS 티켓 상세). 기간은 서버가 티켓 근거에서 정한다(첫 근거 −60초 ~ 마지막 근거 +60초)."""
        if is_demo():
            return dict(mode='demo', counts={})
        cfg = live_cfg()
        spans = ticket_spans(get_tickets().get(ticket_id), cfg.pair_seconds)
        if not spans:
            return dict(mode='live', counts={}, spans=[], threshold=cfg.threshold, checked_at=None)
        return await summary(spans, cfg)

    @router.get('/api/ml/source', dependencies=[Depends(analyst)])
    async def same_source(src: str = Query(..., max_length=64), range: str = Query('24h'), exclude: str = Query('', max_length=5000)):
        """같은 출발지 AI 기록(E11). 구간별 건수 + 38점 이상 최근 20행. 짝짓기는 하지 않는다.
        exclude: 지금 보고 있는 기록의 event_key(쉼표로 여럿). 건수와 표 양쪽에서 빠지고, 뺀 수는 excluded로 알린다."""
        if is_demo():
            return dict(mode='demo', counts={}, recent=[])
        cfg = live_cfg()
        if range not in SOURCE_RANGES:
            raise HTTPException(422, '허용되지 않은 기간입니다 (24h·7d)')
        address = q.clean_ip(src)
        if address is None:
            raise HTTPException(422, '출발지 주소가 올바르지 않습니다')
        left_out = parse_exclude(exclude)
        at = int(now())
        latest = -(-at // 60) * 60
        earliest = latest - SOURCE_RANGES[range]
        result = await cached(('ml-src', address, earliest, left_out),
                              lambda: guarded(q.source_query(address, earliest, latest, cfg, left_out), earliest, latest))
        counts, recent = {}, []
        for row in result['rows']:
            if row.get('row_type') == 'count':
                counts[str(row.get('bucket'))] = int(float(row.get('count') or 0))
            elif row.get('row_type') == 'recent' and len(recent) < q.SOURCE_RECENT:
                recent.append(dict(event_key=row.get('event_key'), event_time=q._int(row.get('event_time')),
                                   request=q.clean_text(f"{row.get('method') or ''} {row.get('path') or ''}".strip(), q.REQUEST_CHARS),
                                   risk=q._int(row.get('risk')), evidence=q.evidence_items(row.get('evidence'))))
        return dict(mode='live', src=address, range=range, earliest=earliest, latest=latest, counts=counts, recent=recent,
                    excluded=len(left_out), threshold=cfg.threshold, checked_at=result['at'])

    @router.get('/api/ml/candidates')
    def candidates(kind: Literal['rule', 'normal', 'pending'], format: Literal['json', 'csv'] = 'json', actor: str = Depends(analyst)):
        """AI 후보 목록(E4). DB만 읽는다(Splunk 0회). 설정이 꺼져 있어도 저장된 후보는 읽힌다(F8)."""
        result = get_tickets().ai_candidates(kind)
        if format == 'json':
            return dict(kind=kind, rows=[candidate_view(r) for r in result['rows']], has_more=result['has_more'], limit=AI_CANDIDATE_LIMIT)
        log.info('AI candidate CSV exported: kind=%s rows=%d has_more=%s by %s', kind, len(result['rows']), result['has_more'], actor)
        name = f"ai-candidates-{kind}-{datetime.now().strftime('%Y%m%d')}.csv"
        return Response(candidates_csv(result['rows']), media_type='text/csv; charset=utf-8',
                        headers={'Content-Disposition': f'attachment; filename="{name}"', 'X-FE-Has-More': 'true' if result['has_more'] else 'false'})

    if view_params is not None:
        @router.get('/api/ml/kpi', dependencies=[Depends(analyst)])
        async def ml_kpi(view=Depends(view_params)):
            """Dashboard AI 의심 요청 칸(2026-12-04). value: 선택 기간·공격자 필터 기준, 서버에 도달한 웹 요청(채점 기록) 중
            AI 위험도 문턱(38) 이상 건수. sources: 그 요청을 보낸 출발지 수. 검색 1회, 60초 캐시(다른 검색과 같음).
            unpaired(12/4): 그중 이벤트 탐색 '유형'이 미탐 의심(경보 없는 출발지)인 것의 수(kpi_unpaired). value가 0이면 검색하지 않는다.
            꺼져 있으면 404 ml_disabled(칸이 까닭을 보인다)."""
            window = view.window
            if is_demo():
                return dict(mode='demo', earliest=window.earliest, latest=window.latest, value=None, sources=None,
                            note='DEMO 모드에서는 AI 기록을 조회하지 않습니다')
            cfg = live_cfg()
            include, exclude = attacker_sources(view.filters.attacker)
            result = await cached(('ml-kpi', window.key, view.filters.attacker, cfg.model_sha256, int(cfg.threshold)),
                                  lambda: guarded(q.kpi_query(cfg, include, exclude), window.earliest, window.latest))
            row = result['rows'][0] if result['rows'] else {}
            number = lambda key: int(float(row.get(key) or 0))
            value = number('count')
            judged = await kpi_unpaired(window, view.filters.attacker, include, exclude, cfg) if value else dict(unpaired=0, unpaired_pending=0, unpaired_unknown=0)
            return dict(mode='live', generated_at=int(now()), earliest=window.earliest, latest=window.latest, value=value,
                        sources=number('sources'), threshold=cfg.threshold, pair_seconds=cfg.pair_seconds, attacker=view.filters.attacker or None,
                        checked_at=result['at'], **judged)

        async def kpi_unpaired(window, attacker, include, exclude, cfg):
            """'미탐 의심' 수(12/4): 칸이 세는 기록을 이벤트 탐색 '유형' 칸과 같은 절차(queries_ml.assemble)로 판정해
            suspect_unpaired를 센다. 검색은 기록 1회 + 검색 B(50절씩, 보통 1회). 실패하거나 기록이 너무 많으면 unpaired=None과 까닭."""
            at = int(now())
            try:
                result = await cached(('ml-kpi-rows', window.key, attacker, cfg.model_sha256, int(cfg.threshold)),
                                      lambda: guarded(q.kpi_records_query(cfg, include, exclude), window.earliest, window.latest))
            except HTTPException:
                return dict(unpaired=None, unpaired_pending=None, unpaired_unknown=None, unpaired_note='미탐 의심 수를 가져오지 못했습니다')
            if len(result['rows']) > q.KPI_ROWS_LIMIT:
                return dict(unpaired=None, unpaired_pending=None, unpaired_unknown=None, unpaired_note=f'기록이 {q.KPI_ROWS_LIMIT:,}건을 넘어 미탐 의심을 세지 않았습니다')
            records = {r['event_key']: q.normalize_record(r) for r in result['rows'] if r.get('event_key')}
            parsed = q.kpi_parsed(records)
            search_keys, skipped = q.plan_lookup(parsed, at, cfg)
            records = {k: v for k, v in records.items() if k in search_keys}
            pairing = q.pairing_from(cfg)
            targets, early = q.pair_targets(records, at, cfg, pairing)
            windows, overflow = q.limit_windows(pairing, targets, q.MAX_PAIR_CLAUSES * q.KPI_PAIR_SEARCHES)
            ids_rows = []
            try:
                for chunk in q.chunk_windows(windows):
                    found = await cached(('ml-ids', pairing.version, tuple(chunk)),
                                         lambda chunk=chunk: guarded(pairing.query(chunk), *pairing.search_range(chunk)))
                    ids_rows += found['rows']
            except HTTPException:
                return dict(unpaired=None, unpaired_pending=None, unpaired_unknown=None, unpaired_note='Suricata 경보 대조에 실패해 미탐 의심을 세지 않았습니다')
            items = q.assemble(parsed, records, ids_rows if windows else None, at, cfg, pairing, skipped, overflow, early)
            return q.label_counts(items)

    return router


def make_lookup(search, cached, now=time.time):
    """검색 A(+B) 절차. (guarded, lookup). 화면 API와 티켓 재확인(verify_ml)이 같은 절차·같은 캐시 키를 쓴다.
    lookup은 (칸 dict, 짝짓기, 레코드 dict)를 돌려준다. 레코드는 티켓 스냅숏(경로·쿼리 전체)에만 쓴다."""
    async def guarded(spl, earliest, latest):
        async with ml_gate:
            rows = await search(spl, earliest, latest)
        return {'rows': rows, 'at': int(now())}

    async def lookup(parsed, cfg, at):
        search_keys, skipped = q.plan_lookup(parsed, at, cfg)
        records = {}
        if search_keys:
            result = await cached(('ml', tuple(sorted(search_keys))),
                                  lambda: guarded(q.record_query(search_keys), *q.record_window(search_keys)))
            records = {r['event_key']: q.normalize_record(r) for r in result['rows'] if r.get('event_key') in search_keys}
        pairing = q.pairing_from(cfg)
        targets, early = q.pair_targets(records, at, cfg, pairing)
        windows, overflow = q.limit_windows(pairing, targets)
        ids_rows, checked_at = None, None
        if windows:
            try:
                result = await cached(('ml-ids', pairing.version, tuple(windows)),
                                      lambda: guarded(pairing.query(windows), *pairing.search_range(windows)))
                ids_rows, checked_at = result['rows'], result['at']
            except HTTPException:
                ids_rows = 'error'  # 짝짓기 실패는 '확인 불가'. 미탐 의심으로 표시하지 않는다(P4)
        items = q.assemble(parsed, records, ids_rows, at, cfg, pairing, skipped, overflow, early, checked_at)
        return items, pairing, records

    return guarded, lookup


def make_verify_ml(search, cached, get_cfg, now=time.time):
    """티켓 생성·근거 추가 때 서버가 다시 확인한다. {키: (칸, 스냅숏 또는 None)}. 화면과 같은 캐시라 60초 안이면 Splunk 0회.
    꺼져 있으면 404 ml_disabled."""
    _, lookup = make_lookup(search, cached, now)

    async def verify_ml(keys):
        cfg = get_cfg()
        if not cfg.enabled:
            raise _disabled()
        parsed = [q.parse_web_key(k) for k in keys]
        items, pairing, records = await lookup(parsed, cfg, int(now()))
        return {key: (items[key], q.snapshot_score(key, second, items[key], records.get(key), pairing)) for key, second in parsed}

    return verify_ml
