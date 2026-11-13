"""P7-2 (11-12): Suricata only. Snort stopped at 12:39, so the dashboard API leaves Snort alerts out of every count, list and
chart, and says how many on the data quality line. The daily report builds its own Filters and keeps its numbers."""
import base64
import json
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import analytics, daily_report, main
from app.queries import CROSS_PAIRING, CUBES, SNORT_OUT, Filters, cube_query, event_query, feed_query

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}


@pytest.fixture(autouse=True)
def clean_cache():
    main.result_cache.clear()
    main.inflight.clear()
    yield
    main.result_cache.clear()
    main.inflight.clear()


@pytest.fixture
def demo_client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        yield c


@pytest.fixture
def live_client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        yield c


def row(**kw):
    base = dict(index='fiveeyes_ids', engine='suricata', n_iface='em1', n_action='alert', fw_direction='-', n_src='10.10.10.100', src_class='attacker',
                attacker_id='kali', threat_type='SQL Injection', severity='Critical', system_rule='-', candidate='0', fp='0', status_class='-', parsed='1',
                to_victim='1', target='victim', count='5', first_seen='10', last_seen='20')
    return {**base, **kw}


CUBE = [row(count='7'), row(engine='snort', n_iface='em0', target='wan_vip', count='40', last_seen='30'),
        row(index='fiveeyes_fw', engine='-', n_iface='em0', n_action='pass', fw_direction='in', threat_type='-', count='3')]
DASHBOARD = Filters(exclude_system=True, exclude_snort=True)


def test_the_dashboard_counts_leave_snort_out_and_the_report_filters_keep_it():
    assert not daily_report.FILTERS.exclude_snort
    kept, left = analytics.kpi(CUBE, None, daily_report.FILTERS, analytics.nat_estimates([])), analytics.kpi(CUBE, None, DASHBOARD, analytics.nat_estimates([]))
    assert kept['cards']['ids_detections']['value'] == 47 and left['cards']['ids_detections']['value'] == 7
    assert kept['total_events']['value'] == 50 and left['total_events']['value'] == 10
    assert left['cards']['ids_detections']['basis'].startswith('Suricata 경보 기준') and kept['cards']['ids_detections']['basis'].startswith('Snort + Suricata')
    funnel = analytics.funnel(CUBE, DASHBOARD)
    assert 'snort' not in [s['id'] for s in funnel['steps']] and 'l2_snort' not in [x['id'] for x in funnel['layers']]
    assert not [p for p in funnel['paths']['ids'] if p['layer'] == 'snort']
    assert [t['count'] for t in funnel['targets']] == [10, 0]
    report_funnel = analytics.funnel(CUBE, daily_report.FILTERS)
    assert [x['id'] for x in report_funnel['layers']] == ['l1_block', 'l2_snort', 'l3_suricata', 'l3_drop', 'l4_web_error']


def test_the_detection_trend_has_no_snort_series():
    win = main.Window(0, 3600, 3600, 'k')
    rows = [dict(r, bucket='0') for r in CUBE]
    assert analytics.timeseries(rows, DASHBOARD, win)['detection']['series'] == ['suricata', 'apache']
    assert analytics.timeseries(rows, Filters(), win)['detection']['series'] == ['snort', 'suricata', 'apache']


def test_attackers_and_the_intro_attacker_ip_top_leave_snort_out():
    profile = [dict(r, gid='1', sid='1000101', signature='X') for r in CUBE if r['index'] == 'fiveeyes_ids']
    minutes = [dict(bucket='60', attacker_id='kali', threat_type='SQL Injection', index='fiveeyes_ids', engine=e, count=n) for e, n in (('suricata', '7'), ('snort', '40'))]
    view = analytics.attackers_view(profile, minutes, CUBE, analytics.nat_estimates([]), 100, exclude_snort=True)
    kali = next(p for p in view['profiles'] if p['id'] == 'kali')
    assert kali['events'] == 7 and kali['per_minute']['max'] == 7 and 'snort' not in [s['id'] for s in kali['layers']]
    # /api/attackers is where the intro's attacker IP Top comes from (introView.attackerRows).
    assert view['attacker_ips']['top'][0]['by_layer']['ids'] == 7
    before = analytics.attackers_view(profile, minutes, CUBE, analytics.nat_estimates([]), 100)
    assert before['attacker_ips']['top'][0]['by_layer']['ids'] == 47
    assert 'engine' in CUBES['attacker_minutes']['by'].split()


def test_data_quality_counts_the_snort_alerts_it_leaves_out():
    quality = analytics.data_quality(CUBE, [], leave_out_snort=True)
    assert quality['excluded_snort']['text'] == '40건 제외(11/12 12:39 중지)' and quality['excluded_snort']['last_seen'] == 30
    assert [s['id'] for s in quality['sources']] == ['fw', 'suricata', 'web']
    assert analytics.data_quality([row()], [], leave_out_snort=True)['excluded_snort']['text'] is None
    report = analytics.data_quality(CUBE, [])
    assert 'excluded_snort' not in report and [s['id'] for s in report['sources']] == ['fw', 'snort', 'suricata', 'web']


def test_dashboard_only_searches_leave_snort_out_in_spl_and_shared_cubes_do_not():
    for query in (event_query('all', '', 50, 0), event_query('all', 'x', 50, 0, Filters(attacker='kali'), True, True), feed_query(Filters())):
        assert query.count(SNORT_OUT) == 1 and query.index(SNORT_OUT) < query.index('| sort 0 -_time')
    assert SNORT_OUT not in event_query('all', '', 50, 0, keep_snort=True) and SNORT_OUT not in feed_query(Filters(), keep_snort=True)
    # The daily report's cube searches stay as they were.
    for name in daily_report.CUBE_NAMES:
        assert SNORT_OUT not in cube_query(name, 300)
    assert 'coalesce(engine,"-")' in SNORT_OUT  # firewall and web lines have no engine and must stay


def test_demo_api_answers_have_no_snort(demo_client):
    q = 'range=24h'
    kpi = demo_client.get(f'/api/kpi?{q}', headers=AUTH).json()
    suricata = demo_client.get(f'/api/kpi?{q}&engine=suricata', headers=AUTH).json()
    assert kpi['cards']['ids_detections']['value'] == suricata['cards']['ids_detections']['value']
    assert 'l2_snort' not in [x['id'] for x in demo_client.get(f'/api/funnel?{q}', headers=AUTH).json()['layers']]
    assert 'snort' not in demo_client.get(f'/api/timeseries?{q}', headers=AUTH).json()['detection']['series']
    detections = demo_client.get(f'/api/detections?{q}', headers=AUTH).json()
    assert {s['engine'] for s in detections['signatures']} <= {'suricata'} and detections['cross'] == []
    assert 'snort' not in demo_client.get('/api/filters', headers=AUTH).json()['engines']
    assert all(r.get('engine') != 'snort' for r in demo_client.get('/api/events?limit=100', headers=AUTH).json()['rows'])
    assert all(r.get('engine') != 'snort' for r in demo_client.get('/api/feed', headers=AUTH).json()['rows'])
    quality = demo_client.get('/api/data-quality', headers=AUTH).json()
    assert 'snort' not in [s['id'] for s in quality['sources']] and quality['excluded_snort']['total'] > 0


def test_detections_runs_no_cross_detection_search(live_client):
    searches = []

    def handler(request):
        searches.append(parse_qs(request.content.decode())['search'][0])
        return httpx.Response(200, text='')
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')
    body = live_client.get('/api/detections?range=24h', headers=AUTH)
    assert body.status_code == 200 and body.json()['cross'] == [] and body.json()['cross_summary'] == []
    assert len(searches) == 2 and not any(CROSS_PAIRING in s for s in searches)
