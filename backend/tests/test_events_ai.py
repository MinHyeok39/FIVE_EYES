"""이벤트 탐색의 AI 위험도 조건(2026-12-04, 팀장 지시 권고 A): /api/events?ai=suspect는 Dashboard AI 위험 판정 칸과 같은 기준
(현재 모델로 채점된 웹 요청, risk>=문턱, 선택 기간, 공격자 필터)의 웹 요청만 낸다. Splunk는 MockTransport가 답한다(합성 값만).
실습망 주소는 설정(RULES)에서 읽는다."""
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main, ml_routes
from app import queries_ml as q
from app.queries import BASE, INDEX_TERMS, Filters, event_query
from app.settings_rules import OTHER, RULES
from app.tickets import make_event_key

LOGIN = 'test-only-login-12345'
AUTH = ('analyst', LOGIN)
ATTACKER = RULES.attackers[0]
CFG = SimpleNamespace(enabled=True, schema='fe-ml-webrisk/1', model_sha256='m' * 64, threshold=38)


class FakeSplunk:
    """모든 검색에 빈 결과. 검색 문안과 기간만 모은다."""
    def __init__(self):
        self.calls = []
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def handle(self, request):
        form = parse_qs(request.content.decode())
        self.calls.append((form['search'][0], int(form['earliest_time'][0]), int(form['latest_time'][0])))
        return httpx.Response(200, text='')

    def ai_calls(self):
        return [c for c in self.calls if 'index=fiveeyes_ml' in c[0]]


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', LOGIN)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    state = SimpleNamespace(cfg=CFG)
    monkeypatch.setattr(main, 'ml_config', lambda: state.cfg)
    main.result_cache.clear()
    with TestClient(main.app) as client:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        client.fake, client.state = FakeSplunk(), state
        main.app.state.splunk = client.fake.client
        yield client
    main.result_cache.clear()


# ── 검색 머리 ─────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_head_reads_web_requests_and_the_records_the_card_counts_and_joins_them_by_the_ticket_key():
    spl = q.suspect_web_base(CFG)
    assert spl.startswith(f'search {INDEX_TERMS["fiveeyes_web"]} OR (index=fiveeyes_ml sourcetype="fiveeyes:ml:webrisk" '
                          f'schema="fe-ml-webrisk/1" model_sha256="{"m" * 64}" status="scored")')
    # 웹 행의 키 = tickets.make_event_key와 같은 규칙: v1.<index>.<초>.<sha256(_raw)>
    assert ' | eval ai_key=if(index="fiveeyes_web","v1.fiveeyes_web.".floor(_time).".".sha256(_raw),event_key)' in spl
    raw = 'GET /index.php HTTP/1.1'
    assert make_event_key('fiveeyes_web', '1764800000.000', raw) == 'v1.fiveeyes_web.1764800000.' + hashlib.sha256(raw.encode()).hexdigest()
    assert ' | where index="fiveeyes_web" OR (risk>=38)' in spl
    assert ' | eventstats count(eval(index="fiveeyes_ml")) as ai_hits by ai_key | where index="fiveeyes_web" AND ai_hits>0' in spl
    assert spl.endswith(' | fields - ai_key ai_hits'), 'the list keeps the web rows as they are'
    assert '[' not in spl, 'no subsearch: no result cap on how many records can match'


def test_the_record_condition_is_the_cards_own_one():
    # 칸(kpi_query)의 where 셋과 같은 식: 문턱, 그 공격자의 주소만(옛 주소는 끝 시각까지), 기타는 모든 공격자 주소를 뺀 나머지.
    include, exclude = ml_routes.attacker_sources(ATTACKER.id)
    assert q.suspect_condition(CFG, include, exclude) == f'risk>=38 AND ({q.source_condition(include)})'
    assert f'src={json.dumps(ATTACKER.ip)}' in q.suspect_condition(CFG, include, exclude)
    include, exclude = ml_routes.attacker_sources(OTHER)
    assert include is None and q.suspect_condition(CFG, include, exclude) == f'risk>=38 AND NOT ({q.source_condition(exclude)})'
    assert q.suspect_condition(SimpleNamespace(threshold=40.0)) == 'risk>=40'
    kpi = q.kpi_query(CFG, *ml_routes.attacker_sources(ATTACKER.id))
    assert f'| where risk>=38 | where {q.source_condition(ml_routes.attacker_sources(ATTACKER.id)[0])} |' in kpi


def test_event_query_with_a_head_keeps_everything_after_the_head():
    plain = event_query('fiveeyes_web', 'union', 50, 100, Filters(iface='wan', exclude_snort=True), parsed=True)
    head = 'search ' + INDEX_TERMS['fiveeyes_web']
    assert plain.startswith(head)
    joined = event_query('fiveeyes_web', 'union', 50, 100, Filters(iface='wan', exclude_snort=True), parsed=True, base='search X')
    assert joined == 'search X' + plain[len(head):], 'search word, filters, head 151 and paging are the plain list\'s'
    assert event_query('all', '', 50, 0) .startswith(BASE)


# ── /api/events?ai=suspect ────────────────────────────────────────────────────────────────────────────────────────

def test_the_list_asks_for_the_cards_basis_with_the_period_and_the_list_paging(api):
    body = api.get('/api/events?ai=suspect&source=fiveeyes_web&range=7d&view=parsed&limit=50&offset=50&exclude_system=true', auth=AUTH).json()
    assert body['rows'] == [] and body['offset'] == 50 and body['has_more'] is False
    [(spl, earliest, latest)] = api.fake.ai_calls()
    assert latest - earliest == 604800
    assert spl.startswith(q.suspect_web_base(CFG, None, None))
    assert ' | sort 0 -_time | head 101 | streamstats count as row | where row>50' in spl, 'same page size and offset rules'
    assert 'isnull(system_rule)' in spl, 'the other filters work as on the plain list'


def test_the_attacker_filter_is_the_cards_rule_on_the_record_side_only(api):
    api.get(f'/api/events?ai=suspect&source=fiveeyes_web&range=24h&view=parsed&attacker={ATTACKER.id}&iface=em0', auth=AUTH)
    [(spl, _, _)] = api.fake.ai_calls()
    assert spl.startswith(q.suspect_web_base(CFG, *ml_routes.attacker_sources(ATTACKER.id)))
    # 행 쪽 필터 줄(filter_where)에는 공격자 조건이 없다. 공격자 값 자체는 정규화 식(attacker_id 계산)에 늘 들어 있다.
    assert ' | where n_iface="em0"' in spl and ' | where attacker_id=' not in spl, 'not tested again on the row with the event screen\'s own rule'


def test_source_all_means_web_and_another_source_is_refused(api):
    api.get('/api/events?ai=suspect&source=all&range=24h&view=parsed', auth=AUTH)
    [(spl, _, _)] = api.fake.ai_calls()
    assert spl.startswith('search ' + INDEX_TERMS['fiveeyes_web'] + ' OR (index=fiveeyes_ml')
    calls = len(api.fake.calls)
    for source in ('fiveeyes_fw', 'fiveeyes_ids'):
        response = api.get(f'/api/events?ai=suspect&source={source}&range=24h', auth=AUTH)
        assert response.status_code == 422 and 'Apache 웹' in response.json()['detail']
    assert api.get('/api/events?ai=yes&range=24h', auth=AUTH).status_code == 422
    assert len(api.fake.calls) == calls, 'nothing searched for a refused request'


def test_off_or_demo_searches_nothing(api, monkeypatch):
    api.state.cfg = SimpleNamespace(**{**vars(CFG), 'enabled': False})
    response = api.get('/api/events?ai=suspect&source=fiveeyes_web&range=24h', auth=AUTH)
    assert response.status_code == 404 and response.json()['code'] == 'ml_disabled'
    api.state.cfg = CFG
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    body = api.get('/api/events?ai=suspect&source=fiveeyes_web&range=24h', auth=AUTH).json()
    assert body['rows'] == [] and 'DEMO' in body['window_note']
    assert api.fake.calls == []


def test_without_the_condition_the_list_is_unchanged(api):
    api.get(f'/api/events?source=fiveeyes_web&range=24h&view=parsed&attacker={ATTACKER.id}', auth=AUTH)
    assert api.fake.ai_calls() == []
    spl = api.fake.calls[0][0]
    assert spl.startswith('search ' + INDEX_TERMS['fiveeyes_web'] + ' |') and f' | where attacker_id={json.dumps(ATTACKER.id)}' in spl
