"""Dashboard AI 의심 요청 칸의 '미탐 의심' 수(2026-12-04): 칸이 세는 기록을 이벤트 탐색 '유형' 칸과 같은 절차로 판정해
suspect_unpaired(미탐 의심(경보 없는 출발지))만 센다. Splunk는 MockTransport가 답한다(합성 값·문서용 주소만)."""
import json
import time
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import main, ml_routes
from app import queries_ml as q
from app.tickets import TicketError, make_event_key

LOGIN = 'test-only-login-12345'
AUTH = ('analyst', LOGIN)
NOW = int(time.time())  # main.search는 실제 시각 기준 30일 안만 받는다
A, B, C, D = '192.0.2.11', '192.0.2.12', '192.0.2.13', '192.0.2.14'


def cfg(**extra):
    return SimpleNamespace(**dict(enabled=True, schema='fe-ml-webrisk/1', model_sha256='m' * 64, threshold=38, reference_min=30, pairing='source',
                                  pair_seconds=60, settle_seconds=30, pending_seconds=300, coverage_start=None, **extra))


def rec(src, t, risk=50, threshold='38', band=None, n=0):
    raw = f'{src} - - "GET /x?{n} HTTP/1.1" 200'
    return dict(event_key=make_event_key('fiveeyes_web', t, raw), event_time=str(t), scored_at=f'{t + 40}.0', src=src, schema='fe-ml-webrisk/1',
                status='scored', risk=str(risk), band=band or ('suspect' if risk >= 38 else 'ref'), threshold=threshold, model_sha256='m' * 64)


# A: 15초 뒤 같은 출발지 경보(짝 있음), B: 경보 없음(미탐 의심), C: 방금 들어옴(확인 중), D: 문턱이 다른 기록(모델 불일치),
# B2: B의 두 번째 요청(경보 없음), A2: A보다 85초 이른 요청(경보와 100초 → ±60초 밖이라 미탐 의심)
RECORDS = [rec(A, NOW - 3000), rec(B, NOW - 2000), rec(C, NOW - 20), rec(D, NOW - 1000, threshold='40'), rec(B, NOW - 1900, n=2),
           rec(A, NOW - 3000 - 85, n=3)]
ALERTS = [(A, NOW - 3000 + 15, 2)]


class FakeSplunk:
    """칸 건수(stats), 칸 기록(kpi_records_query), 검색 A(record_query), 검색 B(pair_src)에 답한다."""
    def __init__(self):
        self.calls, self.fail, self.zero = [], None, False
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def handle(self, request):
        form = parse_qs(request.content.decode())
        spl = form['search'][0]
        self.calls.append(spl)
        if self.fail and self.fail in spl:
            return httpx.Response(500, text='boom')
        if spl.endswith('| stats count, dc(src) as sources'):
            rows = [dict(count='0', sources='0')] if self.zero else [dict(count=str(len(RECORDS)), sources=str(len({r['src'] for r in RECORDS})))]
        elif '| dedup event_key | head ' in spl and 'where in(event_key' not in spl:
            rows = RECORDS
        elif 'where in(event_key' in spl:
            rows = [r for r in RECORDS if json.dumps(r['event_key']) in spl]
        elif 'pair_src' in spl:
            rows = []
            for a, b, src in ((int(x), int(y), json.loads(s)) for x, y, s in __import__('re').findall(r'\(earliest=(\d+) latest=(\d+) ("[^"]+")\)', spl)):
                rows += [dict(pair_src=s, sec=str(t), count=str(c)) for s, t, c in ALERTS if s == src and a <= t < b]
        else:
            rows = []
        return httpx.Response(200, text='\n'.join(json.dumps(dict(preview=False, result=r)) for r in rows))


@pytest.fixture
def app(monkeypatch):
    state = SimpleNamespace(cfg=cfg())
    fake = FakeSplunk()
    monkeypatch.setattr(main.settings, 'dashboard_password', LOGIN)
    main.app.state.splunk = fake.client
    main.result_cache.clear()
    api = FastAPI()
    api.add_exception_handler(TicketError, main.ticket_error)
    api.include_router(ml_routes.create_router(main.analyst, main.search, main.cached, lambda: state.cfg, lambda: False, lambda: None,
                                               now=lambda: NOW, view_params=main.view_params))
    with TestClient(api) as client:
        client.fake, client.state, client.api = fake, state, api
        yield client
    main.result_cache.clear()


def test_the_records_are_the_cells_own_with_the_screen_fields():
    spl = q.kpi_records_query(cfg(), include=[('192.0.2.1', None)])
    assert spl.startswith(f'{q.BASE} schema="fe-ml-webrisk/1" model_sha256="{"m" * 64}" status="scored" | where risk>=38 AND (src="192.0.2.1")')
    assert spl.endswith(f' | sort 0 -scored_at | dedup event_key | head {q.KPI_ROWS_LIMIT + 1} | table ' + ' '.join(q.KPI_RECORD_FIELDS))
    assert q.kpi_records_query(cfg(), exclude=[('192.0.2.1', None)]).split(' | sort')[0].endswith('| where risk>=38 AND NOT (src="192.0.2.1")')
    assert not {'path', 'query', 'evidence'} & set(q.KPI_RECORD_FIELDS), 'no request text is read for a count'
    assert [len(c) for c in q.chunk_windows(list(range(120)))] == [50, 50, 20]


def test_the_cell_counts_the_screens_unpaired_label_only(app):
    body = app.get('/api/ml/kpi?range=24h', auth=AUTH).json()
    assert (body['value'], body['sources'], body['pair_seconds']) == (6, 4, 60)
    assert 'pending' not in body, 'the old ticket count stays gone; the AI 확인 중 count has its own name'
    # 미탐 의심: B 둘, A2(경보와 100초 → ±60초 밖). 짝 있음 A, 확인 중 C, 모델 불일치 D는 세지 않는다.
    assert (body['unpaired'], body['unpaired_pending'], body['unpaired_unknown']) == (3, 1, 0)
    pair = [c for c in app.fake.calls if 'pair_src' in c]
    assert len(pair) == 1 and C not in pair[0] and D not in pair[0], 'only the due suspect records are paired, in one search'


def test_the_count_is_the_event_screens_label_for_the_same_records(app):
    # 이벤트 탐색 '유형' 칸의 절차(make_lookup: 검색 A + 검색 B → assemble)로 같은 기록을 판정한 값과 같다.
    _, lookup = ml_routes.make_lookup(main.search, main.cached, now=lambda: NOW)
    parsed = [q.parse_web_key(r['event_key']) for r in RECORDS]

    async def screen():
        items, _, _ = await lookup(parsed, app.state.cfg, NOW)
        return items
    import asyncio
    items = asyncio.run(screen())
    labels = {k: v['label'] for k, v in items.items()}
    assert sorted(labels.values()) == sorted(['suspect_paired', 'suspect_unpaired', 'suspect_pending', 'model_mismatch', 'suspect_unpaired', 'suspect_unpaired'])
    main.result_cache.clear()
    body = app.get('/api/ml/kpi?range=24h', auth=AUTH).json()
    assert body['unpaired'] == list(labels.values()).count('suspect_unpaired')
    assert q.label_counts(items) == dict(unpaired=body['unpaired'], unpaired_pending=body['unpaired_pending'], unpaired_unknown=body['unpaired_unknown'])


def test_nothing_more_is_searched_when_the_cell_is_zero(app):
    app.fake.zero = True
    body = app.get('/api/ml/kpi?range=1h', auth=AUTH).json()
    assert (body['value'], body['unpaired'], body['unpaired_pending'], body['unpaired_unknown']) == (0, 0, 0, 0)
    assert len(app.fake.calls) == 1 and app.fake.calls[0].endswith('| stats count, dc(src) as sources')


def test_a_failed_pairing_or_too_many_records_gives_no_number_and_says_why(app, monkeypatch):
    app.fake.fail = 'pair_src'
    body = app.get('/api/ml/kpi?range=24h', auth=AUTH).json()
    assert body['value'] == 6 and body['unpaired'] is None and '대조에 실패' in body['unpaired_note']
    app.fake.fail = None
    main.result_cache.clear()
    monkeypatch.setattr(q, 'KPI_ROWS_LIMIT', 4)
    body = app.get('/api/ml/kpi?range=7d', auth=AUTH).json()
    assert body['value'] == 6 and body['unpaired'] is None and '4건을 넘어' in body['unpaired_note']


def test_the_cells_pairing_has_one_window_per_source_and_judges_like_per_request_windows():
    pairing = q.SourcePairing()
    # 한 출발지의 요청 300개가 200초씩 떨어져 있으면 요청마다 창이 300개다(상한 50 → 250개가 확인 불가). 출발지 창은 하나.
    targets = {f'k{i}': (A, NOW - 70000 + 200 * i) for i in range(300)}
    assert len(q.limit_windows(pairing, targets)[1]) == 250
    kept, overflow = q.source_spans(pairing, targets)
    assert kept == [(A, NOW - 70000 - 60, NOW - 70000 + 200 * 299 + 61)] and overflow == set()
    # 판정은 같다: 경보 두 개(요청 0의 +60초, 요청 1의 −61초)로 요청마다 창일 때와 출발지 창일 때를 비교한다.
    alerts = [dict(pair_src=A, sec=str(NOW - 70000 + 60), count='1'), dict(pair_src=A, sec=str(NOW - 70000 + 200 - 61), count='1')]
    for key, (src, t) in targets.items():
        assert pairing.classify(src, t, alerts)['state'] == ('found' if key == 'k0' else 'none')
    many = {f'k{i}': (f'192.0.2.{i}', NOW - 3000) for i in range(1, 6)}
    kept, overflow = q.source_spans(pairing, many, limit=3)
    assert len(kept) == 3 and len(overflow) == 2, 'past the limit: those sources are 확인 불가, never 미탐 의심'
