"""Dashboard 수치 칸 서버 쪽(2026-12-04): 차단 칸의 방화벽 수, /api/kpi?compare=false, /api/ml/kpi, /api/mdr/summary,
AI 미탐 의심 티켓의 '판정 대기'. Splunk는 MockTransport가 답한다(합성 값만). 실습망 주소는 설정(RULES)에서 읽는다."""
import json
import re
import sqlite3
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import analytics, main, ml_routes, queries_mdr
from app import queries_ml as q
from app.queries import Filters
from app.settings_rules import OTHER, RULES
from app.tickets import TicketError, TicketStore

LOGIN = 'test-only-login-12345'
AUTH = ('analyst', LOGIN)   # httpx basic auth (TestClient auth=)
ATTACKER = RULES.attackers[0]
SECOND = RULES.attackers[1]


def lines(rows):
    return httpx.Response(200, text='\n'.join(json.dumps(dict(preview=False, result=r)) for r in rows))


class FakeSplunk:
    """AI 칸(fiveeyes_ml … | stats count, dc(src))과 MDR 칸(fiveeyes_mdr … dc(host)) 검색만 답한다. 그 밖은 빈 결과."""
    def __init__(self):
        self.calls, self.ml_count, self.ml_sources, self.mdr_row, self.fail = [], 0, 0, None, None
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def handle(self, request):
        form = parse_qs(request.content.decode())
        spl = form['search'][0]
        self.calls.append((spl, int(form['earliest_time'][0]), int(form['latest_time'][0])))
        if self.fail and self.fail in spl:
            return httpx.Response(500, text='boom')
        if 'index=fiveeyes_ml' in spl and spl.endswith('| stats count, dc(src) as sources'):
            return lines([dict(count=str(self.ml_count), sources=str(self.ml_sources))])
        if 'index=fiveeyes_mdr' in spl and 'dc(host) as hosts' in spl:
            return lines([self.mdr_row] if self.mdr_row else [])
        return lines([])


# ── 차단 칸: 공격 출발지의 방화벽 차단, Top 차단 출발지와 같은 잡음 규칙 ─────────────────────────────────────────────

def fw(n, src_class='attacker', system_rule='-', action='block', attacker=None, scope='-'):
    return dict(index='fiveeyes_fw', n_action=action, src_class=src_class, candidate='0', n_src='192.0.2.7', count=str(n),
                attacker_id=attacker or ATTACKER.id, system_rule=system_rule, fw_scope=scope, to_victim='1', fw_direction='in')


def test_block_card_counts_attack_source_blocks_with_the_noise_rule_of_the_top_list():
    rows = [fw(5), fw(3, src_class='external', attacker=OTHER), fw(7, src_class='internal', attacker=OTHER), fw(11, system_rule='dns_noise'),
            fw(13, action='pass'), fw(17, attacker=SECOND.id)]
    noise_out = analytics.kpi(rows, None, Filters(exclude_system=True, exclude_snort=True), analytics.nat_estimates([]))['cards']['fw_block']
    assert noise_out['attack_sources'] == 5 + 3 + 17                        # internal, the noise rule and the pass stay out
    noise_in = analytics.kpi(rows, None, Filters(exclude_system=False, exclude_snort=True), analytics.nat_estimates([]))['cards']['fw_block']
    assert noise_in['attack_sources'] == 5 + 3 + 11 + 17                     # 잡음 포함: the same switch as Top 차단 출발지
    one = analytics.kpi(rows, None, Filters(attacker=SECOND.id, exclude_system=True, exclude_snort=True), analytics.nat_estimates([]))['cards']['fw_block']
    assert one['attack_sources'] == 17
    assert noise_out['value'] == 5 + 3 + 7 + 17                              # the plain FW 차단 count is as before


def test_kpi_compare_false_skips_the_previous_period_search(monkeypatch):
    asked = []

    async def cube_data(name, window, dport=0):
        asked.append(window.key)
        return []

    async def no_estimates(window):
        return analytics.nat_estimates([])
    monkeypatch.setattr(main, 'cube_data', cube_data)
    monkeypatch.setattr(main, 'estimates_for', no_estimates)
    view = main.View(main.make_window('24h', None, None), main.make_filters(exclude_system=True, exclude_snort=True))
    import asyncio
    with_compare = asyncio.run(main.kpi(view))
    assert asked == ['24h', 'prev:24h'] and with_compare['previous_earliest'] is not None
    asked.clear()
    without = asyncio.run(main.kpi(view, compare=False))
    assert asked == ['24h'] and without['previous_earliest'] is None
    assert without['cards']['ids_detections']['previous'] is None


# ── AI 의심 요청 칸 ───────────────────────────────────────────────────────────────────────────────────────────────

def test_ai_kpi_query_is_the_summary_rule_counting_requests_and_their_sources():
    cfg = SimpleNamespace(schema='fe-ml-webrisk/1', model_sha256='m' * 64, threshold=38)
    spl = q.kpi_query(cfg)
    assert spl == (f'{q.BASE} schema="fe-ml-webrisk/1" model_sha256="{"m" * 64}" status="scored" | where risk>=38 | stats count, dc(src) as sources')
    one = q.kpi_query(cfg, include=[('192.0.2.1', None), ('192.0.2.2', 1790000000)])
    assert '| where src="192.0.2.1" OR (src="192.0.2.2" AND _time<=1790000000) | stats count, dc(src) as sources' in one
    rest = q.kpi_query(cfg, exclude=[('192.0.2.1', None)])
    assert rest.endswith('| where NOT (src="192.0.2.1") | stats count, dc(src) as sources')
    assert q.source_condition([]) == 'false()'
    assert q.source_condition([('1.2.3.4" OR true()', None)]).startswith('src="1.2.3.4\\" OR true()"')  # a value never leaves its literal


def test_attacker_filter_becomes_the_attackers_own_addresses():
    assert ml_routes.attacker_sources('') == (None, None)
    include, exclude = ml_routes.attacker_sources(ATTACKER.id)
    assert include[0] == (ATTACKER.ip, None) and exclude is None
    assert include[1:] == [(ip, until) for ip, until, _ in ATTACKER.past_ips]
    include, exclude = ml_routes.attacker_sources(OTHER)
    assert include is None and {ip for ip, _ in exclude} == {a.ip for a in RULES.attackers} | {p[0] for a in RULES.attackers for p in a.past_ips}


@pytest.fixture
def ml_app(monkeypatch):
    # 12/4 '미탐 의심' 수: 칸 기록을 이벤트 탐색과 같은 절차로 판정하므로 짝짓기 설정(rules.yaml ml과 같은 값)도 둔다.
    state = SimpleNamespace(cfg=SimpleNamespace(enabled=True, schema='fe-ml-webrisk/1', model_sha256='m' * 64, threshold=38, reference_min=30,
                                                pairing='source', pair_seconds=60, settle_seconds=30, pending_seconds=300, coverage_start=None),
                            demo=False, store=None)
    fake = FakeSplunk()
    monkeypatch.setattr(main.settings, 'dashboard_password', LOGIN)
    main.app.state.splunk = fake.client
    main.result_cache.clear()
    app = FastAPI()
    app.add_exception_handler(TicketError, main.ticket_error)

    def tickets():
        if isinstance(state.store, TicketError):
            raise state.store
        return state.store
    app.include_router(ml_routes.create_router(main.analyst, main.search, main.cached, lambda: state.cfg, lambda: state.demo,
                                               tickets, view_params=main.view_params))
    with TestClient(app) as client:
        client.fake, client.state = fake, state
        yield client
    main.result_cache.clear()


def test_ai_kpi_counts_once_per_minute_and_follows_the_attacker_filter(ml_app):
    ml_app.fake.ml_count, ml_app.fake.ml_sources = 41, 3
    first = ml_app.get('/api/ml/kpi?range=24h', auth=AUTH)
    assert first.status_code == 200
    body = first.json()
    assert (body['value'], body['sources'], body['threshold'], body['mode']) == (41, 3, 38, 'live')
    assert 'pending' not in body, 'the cell shows the sources now (12/4), so the ticket store is not read'
    assert body['latest'] - body['earliest'] == 86400
    assert ml_app.get('/api/ml/kpi?range=24h', auth=AUTH).json()['value'] == 41
    # 12/4: 건수 검색 하나에 '미탐 의심'을 세는 기록 검색이 하나 더 붙는다(이 가짜 Splunk는 기록을 주지 않아 검색 B는 없다).
    counts = lambda: [c for c in ml_app.fake.calls if c[0].endswith('| stats count, dc(src) as sources')]
    assert len(counts()) == 1 and len(ml_app.fake.calls) == 2, 'the second ask within 60 s is the cached answer'
    ml_app.get(f'/api/ml/kpi?range=24h&attacker={ATTACKER.id}', auth=AUTH)
    spl = counts()[-1][0]
    assert f'| where src="{ATTACKER.ip}"' in spl and len(counts()) == 2
    ml_app.get('/api/ml/kpi?range=24h&attacker=other', auth=AUTH)
    assert '| where NOT (' in counts()[-1][0]
    assert ml_app.get('/api/ml/kpi?range=24h&attacker=nobody', auth=AUTH).status_code == 422


def test_ai_kpi_does_not_need_the_ticket_store(ml_app):
    ml_app.fake.ml_count, ml_app.fake.ml_sources = 3, 1
    ml_app.state.store = TicketError(503, '티켓 저장소를 사용할 수 없습니다', 'store_unavailable')
    body = ml_app.get('/api/ml/kpi?range=1h', auth=AUTH).json()
    assert (body['value'], body['sources']) == (3, 1)
    ml_app.fake.ml_count, ml_app.fake.ml_sources = 0, 0
    main.result_cache.clear()
    assert ml_app.get('/api/ml/kpi?range=1h', auth=AUTH).json()['sources'] == 0


def test_ai_kpi_failure_off_and_demo(ml_app):
    ml_app.fake.fail = 'index=fiveeyes_ml'
    assert ml_app.get('/api/ml/kpi?range=24h', auth=AUTH).status_code == 502
    ml_app.state.cfg.enabled = False
    off = ml_app.get('/api/ml/kpi?range=24h', auth=AUTH)
    assert off.status_code == 404 and off.json()['code'] == 'ml_disabled'
    ml_app.state.demo = True
    calls = len(ml_app.fake.calls)
    demo = ml_app.get('/api/ml/kpi?range=24h', auth=AUTH).json()
    assert demo['mode'] == 'demo' and demo['value'] is None and demo['sources'] is None and len(ml_app.fake.calls) == calls
    assert ml_app.get('/api/ml/kpi?range=24h').status_code == 401


def test_candidates_list_has_the_pending_tab(ml_app):
    class Store:
        def ai_candidates(self, kind):
            assert kind == 'pending'
            return dict(rows=[], has_more=False)
    ml_app.state.store = Store()
    assert ml_app.get('/api/ml/candidates?kind=pending', auth=AUTH).json()['kind'] == 'pending'
    assert ml_app.get('/api/ml/candidates?kind=waiting', auth=AUTH).status_code == 422


def test_pending_list_is_ai_tickets_before_a_verdict(tmp_path):
    store = TicketStore(tmp_path)
    store.migrate()
    conn = sqlite3.connect(tmp_path / 'soc.db')
    at = '2026-12-04T10:00:00+09:00'
    for number, (origin, verdict) in enumerate([('ai_suspect', 'pending'), ('ai_suspect', 'pending'), ('ai_suspect', 'false_positive'),
                                                (None, 'pending')], start=1):
        conn.execute('INSERT INTO tickets (id, title, severity, verdict, created_by, origin, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)',
                     (f'FE-20261204-{number:03d}', 't', 'medium', verdict, 'test', origin, at, at))
    conn.execute("INSERT INTO ticket_ai_scores (ticket_id, event_key, event_time, path, query, risk, band, label, threshold, evidence_json,"
                 " pairing_version, model_sha256, attached_by, attached_at) VALUES ('FE-20261204-001', 'k1', ?, '/', '', 40, 'suspect',"
                 " 'suspect_unpaired', 38, '[]', 'v1', 'm', 'test', ?)", (at, at))
    conn.commit()
    conn.close()
    assert not hasattr(store, 'ai_pending_count'), 'nothing counts it any more: the list itself is the 판정 대기 tab'
    rows = store.ai_candidates('pending')['rows']
    assert [r['ticket_id'] for r in rows] == ['FE-20261204-001'] and rows[0]['verdict'] == 'pending'
    assert [r['ticket_id'] for r in store.ai_candidates('normal')['rows']] == []


# ── 단말 탐지(MDR) 칸 ─────────────────────────────────────────────────────────────────────────────────────────────

def test_mdr_summary_query_and_levels():
    spl = queries_mdr.summary_query()
    assert spl.startswith(queries_mdr.BASE + ' | dedup detection_key keepempty=true | eval sev=lower(trim(severity_name))')
    assert spl.endswith('| stats count as total, dc(host) as hosts, count(eval(sev="critical")) as critical, '
                        'count(eval(sev="high")) as high, count(eval(sev="medium")) as medium')
    assert queries_mdr.summary_of([]) == dict(value=0, total=0, hosts=0, levels=dict(critical=0, high=0, medium=0), tone='')
    medium = queries_mdr.summary_of([dict(total='9', hosts='2', critical='0', high='0', medium='3')])
    assert (medium['value'], medium['total'], medium['hosts'], medium['tone']) == (3, 9, 2, 'warn')
    assert queries_mdr.summary_of([dict(total='4', hosts='1', critical='0', high='1', medium='0')])['tone'] == 'danger'
    assert queries_mdr.summary_of([dict(total='4', hosts='1', critical='1', high='0', medium='2')])['value'] == 3
    assert queries_mdr.summary_of([dict(total='5', hosts='1', critical='0', high='0', medium='0')])['tone'] == ''


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', LOGIN)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    main.result_cache.clear()
    with TestClient(main.app) as client:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        client.fake = FakeSplunk()
        main.app.state.splunk = client.fake.client
        yield client
    main.result_cache.clear()


def test_mdr_summary_uses_the_dashboard_period_and_ignores_the_network_filters(api):
    api.fake.mdr_row = dict(total='6', hosts='2', critical='0', high='2', medium='1')
    body = api.get(f'/api/mdr/summary?range=7d&attacker={ATTACKER.id}&exclude_system=true', auth=AUTH).json()
    assert (body['value'], body['total'], body['hosts'], body['tone'], body['levels']) == (3, 6, 2, 'danger', dict(critical=0, high=2, medium=1))
    spl, earliest, latest = api.fake.calls[-1]
    assert latest - earliest == 604800 and 'src=' not in spl and ATTACKER.ip not in spl
    api.get('/api/mdr/summary?range=7d', auth=AUTH)
    assert len(api.fake.calls) == 1, 'cached for 60 s like the other searches'
    custom = api.get('/api/mdr/summary?earliest=2026-12-03T10:00&latest=2026-12-03T22:00', auth=AUTH)
    assert custom.status_code in (200, 422)  # 200 within the search limit; 422 once that day is older than Splunk keeps
    api.fake.fail = 'index=fiveeyes_mdr'
    main.result_cache.clear()
    assert api.get('/api/mdr/summary?range=24h', auth=AUTH).status_code == 502


def test_mdr_summary_in_demo_mode_searches_nothing(api, monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    body = api.get('/api/mdr/summary?range=24h', auth=AUTH).json()
    assert body['value'] is None and 'DEMO' in body['note'] and api.fake.calls == []
