import asyncio
import base64
import json
import time
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
DAY = 86400
ALL_VIEWS = ['/api/kpi', '/api/funnel', '/api/threat-types', '/api/detections', '/api/timeseries', '/api/firewall', '/api/web',
             '/api/attackers', '/api/attackers/kali/timeline', '/api/feed', '/api/data-quality', '/api/events', '/api/overview']


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    main.result_cache.clear()
    main.cache.clear()
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        yield c
    main.result_cache.clear()
    main.cache.clear()


def splunk(handler):
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')


def rows_response(count):
    lines = '\n'.join(json.dumps({'preview': False, 'result': {'n': str(i)}}) for i in range(count))
    return httpx.Response(200, text=lines)


def test_slow_search_is_a_timeout_not_a_splunk_failure(client, monkeypatch):
    monkeypatch.setattr(main.settings, 'splunk_search_timeout_seconds', 0.05)
    async def slow(request):
        await asyncio.sleep(5)
        return httpx.Response(200, text='')
    splunk(slow)
    started = time.monotonic()
    r = client.get('/api/events', headers=AUTH)
    assert r.status_code == 504 and '조회 시간 초과' in r.json()['detail']
    assert time.monotonic() - started < 2


def test_default_timeout_is_sixty_seconds():
    assert main.Settings.model_fields['splunk_search_timeout_seconds'].default == 60




def test_read_timeout_is_also_reported_as_timeout(client):
    def fail(request):
        raise httpx.ReadTimeout('slow', request=request)
    splunk(fail)
    r = client.get('/api/events', headers=AUTH)
    assert r.status_code == 504 and '조회 시간 초과' in r.json()['detail']


def test_connect_failure_stays_a_network_error(client):
    def fail(request):
        raise httpx.ConnectTimeout('down', request=request)
    splunk(fail)
    r = client.get('/api/events', headers=AUTH)
    assert r.status_code == 502 and '조회 시간 초과' not in r.json()['detail']


def test_result_over_the_row_cap_fails_instead_of_returning_part(client):
    splunk(lambda request: rows_response(main.SEARCH_MAX_ROWS + 1))
    r = client.get('/api/funnel', headers=AUTH)
    assert r.status_code == 502 and str(main.SEARCH_MAX_ROWS) in r.json()['detail']


def test_row_cap_still_lets_the_nat_truncation_check_see_one_extra_row():
    assert main.SEARCH_MAX_ROWS == main.NAT_ROW_LIMIT + 1


@pytest.mark.parametrize('days_back,status', [(31, 422), (29, 200)])
def test_custom_window_lookback_limit(client, days_back, status):
    splunk(lambda request: httpx.Response(200, text=''))
    now = int(time.time())
    params = dict(earliest=str(now - days_back * DAY), latest=str(now - days_back * DAY + 3600))
    assert client.get('/api/funnel', params=params, headers=AUTH).status_code == status


def test_rejected_range_never_reaches_splunk(client):
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(200, text='')
    splunk(handler)
    now = int(time.time())
    r = client.get('/api/events', params=dict(earliest=str(now - 40 * DAY), latest=str(now - 39 * DAY)), headers=AUTH)
    assert r.status_code == 422 and '30일' in r.json()['detail'] and not calls


def test_kpi_previous_period_past_the_lookback_is_rejected(client):
    """The previous period would be clipped by Splunk and look like a quiet week."""
    splunk(lambda request: httpx.Response(200, text=''))
    now = int(time.time())
    params = dict(earliest=str(now - 29 * DAY), latest=str(now - 23 * DAY))
    assert client.get('/api/funnel', params=params, headers=AUTH).status_code == 200
    main.result_cache.clear()
    r = client.get('/api/kpi', params=params, headers=AUTH)
    assert r.status_code == 422 and '30일' in r.json()['detail']


def test_search_itself_refuses_more_than_fourteen_days(client):
    now = int(time.time())
    with pytest.raises(main.HTTPException) as e:
        main.check_search_range(now - 15 * DAY, now)
    assert e.value.status_code == 422 and '14일' in e.value.detail
    main.check_search_range(now - 14 * DAY, now)


@pytest.mark.parametrize('path', ALL_VIEWS)
def test_seven_day_screens_never_search_more_than_seven_days_at_once(client, path):
    seen = []
    def handler(request):
        sent = parse_qs(request.content.decode())
        seen.append((int(sent['earliest_time'][0]), int(sent['latest_time'][0])))
        return httpx.Response(200, text='')
    splunk(handler)
    now = int(time.time())
    client.get(path, params=dict(range='7d'), headers=AUTH)
    assert seen
    assert all(latest - earliest <= 7 * DAY for earliest, latest in seen)
    # The furthest any screen looks back is the previous period of the KPI row: 14 days.
    assert all(earliest >= now - 14 * DAY - 5 for earliest, _ in seen)
