"""Commit C (11-12): the intro leaves Snort out of its total by asking /api/kpi a second time with engine=suricata. The
filter runs in Python on the cached cube rows, so that second answer must cost no Splunk search."""
import base64
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}


@pytest.fixture
def live_client(monkeypatch):
    main.result_cache.clear()
    main.inflight.clear()
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        yield c
    main.result_cache.clear()
    main.inflight.clear()


def test_the_suricata_only_kpi_reuses_the_cached_searches(live_client):
    searches = []

    def handler(request):
        searches.append(parse_qs(request.content.decode())['search'][0])
        return httpx.Response(200, text='')
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')
    query = 'range=24h&exclude_system=true'
    assert live_client.get(f'/api/kpi?{query}', headers=AUTH).status_code == 200
    first = len(searches)
    assert first > 0
    body = live_client.get(f'/api/kpi?{query}&engine=suricata', headers=AUTH)
    assert body.status_code == 200 and 'total_events' in body.json() and 'ids_detections' in body.json()['cards']
    assert len(searches) == first, 'the engine filter is applied in Python on the cached rows'


def test_the_snort_only_funnel_reuses_the_cached_searches(live_client):
    searches = []

    def handler(request):
        searches.append(parse_qs(request.content.decode())['search'][0])
        return httpx.Response(200, text='')
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')
    query = 'range=24h&exclude_system=true'
    assert live_client.get(f'/api/funnel?{query}', headers=AUTH).status_code == 200
    first = len(searches)
    body = live_client.get(f'/api/funnel?{query}&engine=snort', headers=AUTH)
    assert body.status_code == 200 and [t['id'] for t in body.json()['targets']] == ['victim', 'wan_vip']
    assert len(searches) == first, 'the victim counts without Snort come from the same cached rows'
