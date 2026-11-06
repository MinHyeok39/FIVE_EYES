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


def test_result_over_the_row_cap_is_its_own_error(client):
    splunk(lambda request: rows_response(main.SEARCH_MAX_ROWS + 1))
    r = client.get('/api/funnel', headers=AUTH)
    assert r.status_code == 413 and '결과가 너무 많습니다' in r.json()['detail'] and '기간을 줄여' in r.json()['detail']


class TrackedStream(httpx.AsyncByteStream):
    """Splunk ends an export job when its connection closes, so every way out of search() must close it."""
    def __init__(self, chunks, wait=0):
        self.chunks, self.wait, self.closed = chunks, wait, False

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk
        await asyncio.sleep(self.wait)

    async def aclose(self):
        self.closed = True


def test_connection_is_closed_when_the_search_times_out(client, monkeypatch):
    monkeypatch.setattr(main.settings, 'splunk_search_timeout_seconds', 0.05)
    stream = TrackedStream([b''], wait=5)
    splunk(lambda request: httpx.Response(200, stream=stream))
    assert client.get('/api/events', headers=AUTH).status_code == 504
    assert stream.closed


def test_connection_is_closed_when_the_row_cap_is_passed(client):
    line = json.dumps({'preview': False, 'result': {'n': '1'}}).encode() + b'\n'
    stream = TrackedStream([line] * (main.SEARCH_MAX_ROWS + 2), wait=5)
    splunk(lambda request: httpx.Response(200, stream=stream))
    assert client.get('/api/funnel', headers=AUTH).status_code == 413
    assert stream.closed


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


def test_kpi_past_the_lookback_keeps_values_and_gives_up_the_comparison(client):
    """The previous period would be clipped by Splunk and look like a quiet week."""
    seen = []
    def handler(request):
        seen.append(int(parse_qs(request.content.decode())['earliest_time'][0]))
        return httpx.Response(200, text='')
    splunk(handler)
    now = int(time.time())
    start = now - 29 * DAY
    r = client.get('/api/kpi', params=dict(earliest=str(start), latest=str(now - 23 * DAY)), headers=AUTH)
    assert r.status_code == 200 and r.json()['previous_earliest'] is None
    assert seen and min(seen) == start  # the previous period was never searched
    body = r.json()
    for card in [*body['cards'].values(), body['total_events']]:
        assert card['value'] == 0 and card['previous'] is None and card['delta'] is None and card['delta_pct'] is None and card['basis']


def test_kpi_inside_the_lookback_still_compares(client):
    seen = []
    def handler(request):
        seen.append(int(parse_qs(request.content.decode())['earliest_time'][0]))
        return httpx.Response(200, text='')
    splunk(handler)
    now = int(time.time())
    start, end = now - 10 * DAY, now - 9 * DAY
    r = client.get('/api/kpi', params=dict(earliest=str(start), latest=str(end)), headers=AUTH)
    assert r.status_code == 200 and r.json()['previous_earliest'] == start - DAY
    assert start - DAY in seen and r.json()['total_events']['previous'] == 0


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
