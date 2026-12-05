import asyncio
import base64
import hashlib
import io
import json
import re
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, quote as url_quote

import httpx
import pypdf
import pytest
from fastapi.testclient import TestClient
from reportlab.pdfbase import pdfmetrics

from app import main, ticket_pdf, ticket_report
from app.settings_rules import KST
from app.ticket_labels import duration_text, history_text
from app.ticket_report import cell, fenced, inline, quote
from app.tickets import MIGRATIONS_DIR, RAW_EXCERPT_MAX, TicketDbError, TicketStore, make_event_key

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
WRITE = {**AUTH, 'X-FE-Request': '1'}
KALI = '10.10.10.100'


def raw_line(n=0, sid=1000101):
    return (f'2026-11-06T10:00:00+09:00 192.168.10.1 suricata[33402]: [Drop] [1:{sid}:5] CUSTOM WEB SQLi - OR/AND tautology '
            f'[Classification: Web Application Attack] [Priority: 1] {{TCP}} {KALI}:{35000 + n} -> 192.168.20.10:80')


def row(n=0, raw=None, index='fiveeyes_ids', epoch=None):
    return dict(_raw=raw or raw_line(n), index=index, epoch=str(epoch or int(time.time()) - 3600 - n), sourcetype='suricata:syslog', host='fiveeyes-pfsense',
                engine='suricata', ids_action='Drop', gid='1', sid='1000101', rev='5', signature='CUSTOM WEB SQLi', proto='TCP',
                src_ip=KALI, dest_ip='192.168.20.10', n_src=KALI, n_dst='192.168.20.10', n_sport=str(35000 + n), n_dport='80', n_proto='tcp',
                n_iface='em2', n_action='Drop', attacker_id='kali', src_class='attacker', threat_type='SQL Injection', severity='High', occurrences='1')


def key_of(r):
    return make_event_key(r['index'], r['epoch'], r['_raw'])


class FakeSplunk:
    """Answers the evidence search from a list, the way Splunk would: by hash, second and index."""
    def __init__(self, rows=()):
        self.rows, self.calls, self.failure = list(rows), [], None
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def handle(self, request):
        sent = parse_qs(request.content.decode())
        self.calls.append(sent)
        if self.failure:
            return self.failure(request)
        spl = sent['search'][0]
        hashes = set(re.findall(r'evidence_sha="([0-9a-f]{64})"', spl))
        wanted = set(re.findall(r'\(index=(\w+) earliest=(\d+) latest=\d+\)', spl))
        found = [r for r in self.rows if hashlib.sha256(r['_raw'].encode()).hexdigest() in hashes and (r['index'], r['epoch']) in wanted]
        return httpx.Response(200, text='\n'.join(json.dumps(dict(preview=False, result=r)) for r in found))


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    main.result_cache.clear()
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        c.splunk = FakeSplunk([row(n) for n in range(60)])
        main.app.state.splunk = c.splunk.client
        c.db = tmp_path / 'soc.db'
        yield c
    main.result_cache.clear()


def create(c, n=0, **extra):
    body = dict(event_keys=[key_of(c.splunk.rows[n])], title='SQLi 시도', severity='high', assignee='시험담당')
    body.update(extra)
    r = c.post('/api/tickets', headers=WRITE, json=body)
    assert r.status_code == 201, r.text
    return r.json()['ticket']['id']


def post(c, tid, action, **body):
    return c.post(f'/api/tickets/{tid}/{action}', headers=WRITE, json=body)


def patch(c, tid, **body):
    return c.patch(f'/api/tickets/{tid}', headers=WRITE, json=body)


def detail(c, tid):
    """Without the running clock, so a record can be compared with itself a moment later."""
    body = c.get(f'/api/tickets/{tid}', headers=AUTH).json()
    if body.get('escalation'):
        body['escalation'].pop('elapsed_seconds')
    return body


def state(c, tid):
    return detail(c, tid)['ticket']['status']


def at_status(c, status, verdict='true_positive'):
    """A ticket walked to a status through the public API only."""
    tid = create(c)
    if status == 'new':
        return tid
    assert post(c, tid, 'status', status='investigating').status_code == 200
    assert patch(c, tid, verdict=verdict).status_code == 200
    # 단계 잠금(D3): 이관은 공격 결과·권고 조치·근거 메모, 종결은 근거 메모가 저장돼 있어야 한다.
    # 오탐·정상 행위의 공격 결과는 '해당 없음'으로 고정이라 보내지 않는다(다른 값은 409).
    attack = {} if verdict in ('false_positive', 'benign') else dict(attack_success='attempted')
    assert patch(c, tid, recommendation='출발지 차단 유지', **attack).status_code == 200
    assert post(c, tid, 'comments', text='근거: 시험 준비 메모').status_code == 200
    if status == 'response_requested':
        assert post(c, tid, 'response-requests', target=KALI, reason='공격 출발지').status_code == 201
    if status == 'escalated':
        assert post(c, tid, 'escalate', reason='침해 확인 필요').status_code == 200
    if status == 'closed':
        assert post(c, tid, 'close', reason='처리 완료').status_code == 200
    assert state(c, tid) == status
    return tid


# ---- safety of the test setup itself

def test_tests_never_use_the_operating_database(api):
    assert not str(main.settings.soc_data_dir).startswith('/var/lib')
    assert main.Settings.model_fields['soc_data_dir'].default == '/var/lib/five-eyes-soc'


# ---- status transitions

ALLOWED_WALKS = [
    ('new', 'status', dict(status='investigating'), 'investigating'),
    ('investigating', 'response-requests', dict(target=KALI, reason='r'), 'response_requested'),
    ('investigating', 'escalate', dict(reason='r'), 'escalated'),
    ('investigating', 'close', dict(reason='r'), 'closed'),
    ('response_requested', 'escalate', dict(reason='r'), 'escalated'),
    ('escalated', 'close', dict(reason='r'), 'closed'),
    ('closed', 'reopen', dict(reason='r'), 'investigating'),
]

@pytest.mark.parametrize('start,action,body,end', ALLOWED_WALKS)
def test_allowed_transitions(api, start, action, body, end):
    tid = at_status(api, start)
    assert post(api, tid, action, **body).status_code < 300
    assert state(api, tid) == end

REFUSED = [
    ('new', 'escalate', dict(reason='r')), ('new', 'close', dict(reason='r')), ('new', 'reopen', dict(reason='r')), ('new', 'response-requests', dict(target=KALI, reason='r')),
    ('investigating', 'reopen', dict(reason='r')), ('investigating', 'status', dict(status='new')),
    ('response_requested', 'status', dict(status='investigating')),
    ('escalated', 'escalate', dict(reason='r')), ('escalated', 'status', dict(status='investigating')), ('escalated', 'reopen', dict(reason='r')),
    ('closed', 'close', dict(reason='r')), ('closed', 'escalate', dict(reason='r')), ('closed', 'response-requests', dict(target=KALI, reason='r')),
    ('closed', 'status', dict(status='closed')),
    ('investigating', 'status', dict(status='closed')), ('investigating', 'status', dict(status='escalated')), ('investigating', 'status', dict(status='response_requested')),
]

@pytest.mark.parametrize('start,action,body', REFUSED)
def test_refused_transitions_are_409_with_a_reason_and_change_nothing(api, start, action, body):
    tid = at_status(api, start)
    before = detail(api, tid)
    r = post(api, tid, action, **body)
    assert r.status_code == 409 and r.json()['detail']
    assert detail(api, tid) == before


@pytest.mark.parametrize('verdict', ['pending', 'false_positive', 'benign'])
def test_escalation_needs_true_positive(api, verdict):
    tid = at_status(api, 'investigating', verdict=verdict)
    r = post(api, tid, 'escalate', reason='r')
    assert r.status_code == 409 and r.json()['code'] == 'verdict_required' and state(api, tid) == 'investigating'


@pytest.mark.parametrize('body', [dict(), dict(reason=''), dict(reason='   ')])
def test_escalation_needs_a_reason_and_empty_is_409(api, body):
    tid = at_status(api, 'investigating')
    r = post(api, tid, 'escalate', **body)
    assert r.status_code == 409 and r.json()['code'] == 'missing_reason' and state(api, tid) == 'investigating'


def test_escalation_reason_is_stored(api):
    tid = at_status(api, 'escalated')
    assert detail(api, tid)['ticket']['escalation_reason'] == '침해 확인 필요'


def test_close_needs_a_verdict_and_a_reason(api):
    tid = at_status(api, 'investigating', verdict='pending')
    r = post(api, tid, 'close', reason='r')
    assert r.status_code == 409 and r.json()['code'] == 'verdict_required'
    patch(api, tid, verdict='false_positive')
    r = post(api, tid, 'close', reason=' ')
    assert r.status_code == 409 and r.json()['code'] == 'missing_reason'
    assert post(api, tid, 'close', reason='오탐').status_code == 200
    t = detail(api, tid)['ticket']
    assert t['close_reason'] == '오탐' and t['closed_at'].endswith('+09:00')


def test_open_block_request_stops_close_until_handled(api):
    tid = at_status(api, 'response_requested')
    r = post(api, tid, 'close', reason='r')
    assert r.status_code == 409 and r.json()['code'] == 'open_response_requests' and state(api, tid) == 'response_requested'
    rid = detail(api, tid)['response_requests'][0]['id']
    assert api.patch(f'/api/response-requests/{rid}', headers=WRITE, json=dict(status='rejected', note='이미 차단')).status_code == 200
    assert post(api, tid, 'close', reason='r').status_code == 200


def test_open_block_request_also_stops_close_when_escalated(api):
    tid = at_status(api, 'response_requested')
    post(api, tid, 'escalate', reason='r')
    assert post(api, tid, 'close', reason='r').json()['code'] == 'open_response_requests'


def test_block_request_result_is_recorded_once(api):
    tid = at_status(api, 'response_requested')
    rid = detail(api, tid)['response_requests'][0]['id']
    assert api.patch(f'/api/response-requests/{rid}', headers=WRITE, json=dict(status='done')).status_code == 200
    r = detail(api, tid)['response_requests'][0]
    assert r['status'] == 'done' and r['handled_by'] == 'analyst' and r['handled_at'].endswith('+09:00')
    assert api.patch(f'/api/response-requests/{rid}', headers=WRITE, json=dict(status='rejected')).status_code == 409
    assert api.patch('/api/response-requests/999', headers=WRITE, json=dict(status='done')).status_code == 404


def test_verdict_is_fixed_while_escalated_other_fields_are_not(api):
    tid = at_status(api, 'escalated')
    r = patch(api, tid, verdict='false_positive')
    assert r.status_code == 409 and r.json()['code'] == 'verdict_locked'
    assert patch(api, tid, verdict='true_positive').status_code == 200  # same value is no change
    assert patch(api, tid, attack_success='blocked', recommendation='웹 규칙 강화').status_code == 200


def test_closed_ticket_takes_comments_only(api):
    tid = at_status(api, 'closed')
    before = detail(api, tid)['ticket']
    assert patch(api, tid, title='x').status_code == 409
    assert post(api, tid, 'events', event_keys=[key_of(api.splunk.rows[1])]).status_code == 409
    assert post(api, tid, 'cert-reply', text='x').status_code == 409
    assert post(api, tid, 'comments', text='사후 메모').status_code == 200
    after = detail(api, tid)['ticket']
    assert after['title'] == before['title'] and after['status'] == 'closed'


def test_cert_reply_is_optional_and_only_while_escalated(api):
    tid = at_status(api, 'investigating')
    assert post(api, tid, 'cert-reply', text='회신').status_code == 409
    post(api, tid, 'escalate', reason='r')
    assert post(api, tid, 'close', reason='회신 없이 종결').status_code == 200
    tid = at_status(api, 'escalated')
    assert post(api, tid, 'cert-reply', text='회신 1').status_code == 200
    assert post(api, tid, 'cert-reply', text='회신 2').status_code == 200
    d = detail(api, tid)
    assert d['ticket']['cert_reply'] == '회신 2'
    replies = [h for h in d['history'] if h['action'] == 'cert_reply']
    assert [(h['from_value'], h['to_value']) for h in replies] == [(None, '회신 1'), ('회신 1', '회신 2')]


@pytest.mark.parametrize('body', [dict(), dict(reason=' ')])
def test_reopen_needs_a_reason(api, body):
    tid = at_status(api, 'closed')
    assert post(api, tid, 'reopen', **body).status_code == 409 and state(api, tid) == 'closed'


def test_reopen_clears_close_fields_but_history_keeps_them(api):
    tid = at_status(api, 'closed')
    post(api, tid, 'reopen', reason='추가 경보')
    d = detail(api, tid)
    assert d['ticket']['closed_at'] is None and d['ticket']['close_reason'] is None and d['ticket']['verdict'] == 'true_positive'
    assert [h['note'] for h in d['history'] if h['action'] == 'close'] == ['처리 완료']
    assert [h['note'] for h in d['history'] if h['action'] == 'reopen'] == ['추가 경보']


# ---- evidence integrity

def test_ticket_evidence_comes_from_splunk(api):
    tid = create(api)
    e = detail(api, tid)['events'][0]
    source = api.splunk.rows[0]
    assert e['event_key'] == key_of(source) and e['raw_excerpt'] == source['_raw'] and e['index'] == 'fiveeyes_ids'
    assert e['signature'] == 'CUSTOM WEB SQLi' and e['src'] == KALI and e['dport'] == '80' and e['event_time'].endswith('+09:00')
    assert e['detail']['n_src'] == KALI and e['detail']['_raw'] == source['_raw']


def test_ticket_defaults_come_from_the_event(api):
    t = detail(api, create(api))['ticket']
    assert t['primary_src'] == KALI and t['primary_dst'] == '192.168.20.10' and t['created_by'] == 'analyst'
    assert t['attacker_label'] and t['verdict'] == 'pending' and t['status'] == 'new' and t['attack_success'] == 'unknown'


@pytest.mark.parametrize('extra', [dict(raw_excerpt='forged'), dict(events=[dict(signature='forged')]), dict(detail_json='{}'), dict(created_by='x'), dict(status='closed')])
def test_client_cannot_send_evidence_or_server_fields(api, extra):
    body = dict(event_keys=[key_of(api.splunk.rows[0])], title='t', severity='low', **extra)
    assert api.post('/api/tickets', headers=WRITE, json=body).status_code == 422


def test_event_that_splunk_does_not_have_is_refused_and_nothing_is_stored(api):
    forged = make_event_key('fiveeyes_ids', int(time.time()) - 100, 'never logged')
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.rows[0]), forged], title='t', severity='low'))
    assert r.status_code == 409 and r.json()['code'] == 'evidence_not_found'
    assert api.get('/api/tickets', headers=AUTH).json()['total'] == 0


def test_row_whose_text_does_not_match_the_key_is_refused(api):
    good = api.splunk.rows[0]
    key = key_of(good)
    api.splunk.rows = [dict(good, _raw=good['_raw'] + ' altered')]
    # The fake is told to return it for the original hash, the way a wrong Splunk answer would look.
    api.splunk.failure = lambda request: httpx.Response(200, json=dict(preview=False, result=api.splunk.rows[0]))
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key], title='t', severity='low'))
    assert r.status_code == 409 and api.get('/api/tickets', headers=AUTH).json()['total'] == 0


@pytest.mark.parametrize('key', ['x', 'v1.fiveeyes_ids.1.zz', 'v1.fiveeyes_ids.123.' + 'a' * 63, 'v1.fiveeyes_ids.1" | delete.' + 'a' * 64, 'v2.fiveeyes_ids.123.' + 'a' * 64])
def test_malformed_key_never_reaches_splunk(api, key):
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key], title='t', severity='low'))
    assert r.status_code == 422 and not api.splunk.calls


def test_index_outside_the_allow_list_is_refused(api):
    key = make_event_key('fiveeyes_audit', int(time.time()) - 100, 'x')
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key], title='t', severity='low'))
    assert r.status_code == 422 and not api.splunk.calls


def test_splunk_failure_stores_nothing_and_says_so(api):
    api.splunk.failure = lambda request: httpx.Response(500, text='SECRET')
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.rows[0])], title='t', severity='low'))
    assert r.status_code == 502 and 'SECRET' not in r.text
    assert api.get('/api/tickets', headers=AUTH).json()['total'] == 0


def test_evidence_search_timeout_is_reported_as_timeout(api):
    def slow(request):
        raise httpx.ReadTimeout('slow', request=request)
    api.splunk.failure = slow
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.rows[0])], title='t', severity='low'))
    assert r.status_code == 504 and '조회 시간 초과' in r.json()['detail']


def test_evidence_past_the_lookback_limit_is_refused_before_splunk(api):
    key = make_event_key('fiveeyes_ids', int(time.time()) - 40 * 86400, 'old')
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key], title='t', severity='low'))
    assert r.status_code == 422 and '30일' in r.json()['detail'] and not api.splunk.calls


def test_snapshot_stays_when_splunk_is_gone(api):
    tid = create(api)
    expected = detail(api, tid)['events']
    api.splunk.rows = []
    api.splunk.failure = lambda request: httpx.Response(500)
    assert detail(api, tid)['events'] == expected


def test_long_raw_is_cut_and_marked(api):
    api.splunk.rows[0] = row(0, raw='x' * (RAW_EXCERPT_MAX + 100))
    e = detail(api, create(api))['events'][0]
    assert len(e['raw_excerpt']) == RAW_EXCERPT_MAX and e['detail']['raw_truncated'] is True


def test_same_line_twice_in_a_second_is_one_row_with_a_count(api):
    api.splunk.rows[0] = dict(api.splunk.rows[0], occurrences='3')
    assert detail(api, create(api))['events'][0]['occurrences'] == 3


def test_attaching_more_evidence(api):
    tid = at_status(api, 'investigating')
    assert post(api, tid, 'events', event_keys=[key_of(api.splunk.rows[1])]).status_code == 200
    d = detail(api, tid)
    assert len(d['events']) == 2 and sum(h['action'] == 'attach_event' for h in d['history']) == 2
    r = post(api, tid, 'events', event_keys=[key_of(api.splunk.rows[1])])
    assert r.status_code == 409 and r.json()['code'] == 'already_attached'
    assert post(api, 'FE-20261106-999', 'events', event_keys=[key_of(api.splunk.rows[2])]).status_code == 404


def test_duplicate_keys_in_one_request_count_once(api):
    k = key_of(api.splunk.rows[0])
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[k, k], title='t', severity='low'))
    assert r.status_code == 201 and len(r.json()['events']) == 1


def test_events_and_feed_issue_keys_when_live(api):
    def handler(request):
        spl = parse_qs(request.content.decode())['search'][0]
        return httpx.Response(200, text='' if 'table epoch engine gid' in spl else json.dumps(dict(preview=False, result=api.splunk.rows[0])))
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')
    expected = key_of(api.splunk.rows[0])
    assert api.get('/api/events', params=dict(view='parsed'), headers=AUTH).json()['rows'][0]['event_key'] == expected
    assert api.get('/api/feed', headers=AUTH).json()['rows'][0]['event_key'] == expected


# ---- one search, limits

def test_fifty_events_are_one_splunk_search(api):
    keys = [key_of(r) for r in api.splunk.rows[:50]]
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=keys, title='t', severity='low'))
    assert r.status_code == 201 and len(r.json()['events']) == 50
    assert len(api.splunk.calls) == 1


def test_fifty_one_events_are_422_without_a_search(api):
    keys = [key_of(r) for r in api.splunk.rows[:51]]
    assert api.post('/api/tickets', headers=WRITE, json=dict(event_keys=keys, title='t', severity='low')).status_code == 422
    tid = at_status(api, 'investigating')
    calls = len(api.splunk.calls)
    assert post(api, tid, 'events', event_keys=keys).status_code == 422
    assert len(api.splunk.calls) == calls


def test_empty_evidence_is_422(api):
    assert api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[], title='t', severity='low')).status_code == 422


def test_evidence_search_reads_each_second_and_bounds_its_rows():
    from app.queries import evidence_query
    keys = [('fiveeyes_ids', 1000, 'a' * 64), ('fiveeyes_web', 900000, 'b' * 64), ('fiveeyes_ids', 1000, 'c' * 64)]
    spl = evidence_query(keys)
    assert spl.startswith('search (index=fiveeyes_ids earliest=1000 latest=1001) OR ((index=fiveeyes_web (sourcetype="access_combined")) earliest=900000 latest=900001) |')
    assert '| head 4 |' in spl
    assert '_raw' in spl.split('| table ')[1]


def test_evidence_more_than_fourteen_days_apart_is_refused(api):
    now = int(time.time())
    keys = [make_event_key('fiveeyes_ids', now - 20 * 86400, 'a'), make_event_key('fiveeyes_ids', now - 100, 'b')]
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=keys, title='t', severity='low'))
    assert r.status_code == 422 and '14일' in r.json()['detail'] and not api.splunk.calls


def concurrent_posts(api_rows, bodies, handler):
    async def run():
        main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')
        transport = httpx.ASGITransport(app=main.app)
        async with httpx.AsyncClient(transport=transport, base_url='http://testserver') as client:
            return await asyncio.gather(*(client.post('/api/tickets', headers=WRITE, json=b) for b in bodies))
    return asyncio.run(run())


def test_evidence_searches_never_exceed_the_concurrency_limit(api, monkeypatch):
    assert main.MAX_CONCURRENT_SEARCHES == 3
    monkeypatch.setattr(main, 'gate', asyncio.Semaphore(main.MAX_CONCURRENT_SEARCHES))  # the shared one binds to the first event loop
    rows = api.splunk.rows
    running, peak = [0], [0]
    async def handler(request):
        running[0] += 1
        peak[0] = max(peak[0], running[0])
        await asyncio.sleep(0.02)
        running[0] -= 1
        return api.splunk.handle(request)
    bodies = [dict(event_keys=[key_of(rows[n])], title='t', severity='low') for n in range(12)]
    responses = concurrent_posts(rows, bodies, handler)
    assert [r.status_code for r in responses] == [201] * 12
    assert peak[0] == main.MAX_CONCURRENT_SEARCHES
    numbers = {r.json()['ticket']['id'] for r in responses}
    assert len(numbers) == 12  # numbering holds under concurrent creation


def test_same_evidence_shares_one_search_through_the_cache(api, monkeypatch):
    monkeypatch.setattr(main, 'gate', asyncio.Semaphore(main.MAX_CONCURRENT_SEARCHES))
    async def handler(request):
        await asyncio.sleep(0.02)
        return api.splunk.handle(request)
    body = dict(event_keys=[key_of(api.splunk.rows[0])], title='t', severity='low')
    responses = concurrent_posts(api.splunk.rows, [body] * 5, handler)
    assert [r.status_code for r in responses] == [201] * 5
    assert len(api.splunk.calls) == 1
    main.app.state.splunk = api.splunk.client
    assert api.post('/api/tickets', headers=WRITE, json=body).status_code == 201
    assert len(api.splunk.calls) == 1


# ---- input validation

@pytest.mark.parametrize('field,value', [('title', ''), ('title', '   '), ('title', 'x' * 201), ('severity', 'urgent'), ('summary', 'x' * 2001),
                                         ('assignee', 'x' * 65), ('primary_src', 'not-an-ip'), ('attacker_label', 'x' * 121)])
def test_create_validation(api, field, value):
    body = dict(event_keys=[key_of(api.splunk.rows[0])], title='t', severity='low')
    body[field] = value
    assert api.post('/api/tickets', headers=WRITE, json=body).status_code == 422


@pytest.mark.parametrize('body', [dict(verdict='maybe'), dict(severity='x'), dict(attack_success='x'), dict(title=''), dict(status='closed'), dict(created_by='x')])
def test_patch_validation(api, body):
    assert patch(api, create(api), **body).status_code == 422


@pytest.mark.parametrize('target', ['not-an-ip', '127.0.0.1', '0.0.0.0', '224.0.0.1', '169.254.1.1', '10.10.10.100/24', ''])
def test_block_target_must_be_a_blockable_ip(api, target):
    tid = at_status(api, 'investigating')
    assert post(api, tid, 'response-requests', target=target, reason='r').status_code == 422
    assert detail(api, tid)['response_requests'] == []


@pytest.mark.parametrize('target', ['192.168.20.10', '192.168.10.10', '192.168.0.5', '10.10.10.128', '172.16.0.1', '10.10.10.129'])
def test_internal_block_target_needs_a_second_confirmation(api, target):
    tid = at_status(api, 'investigating')
    r = post(api, tid, 'response-requests', target=target, reason='r')
    assert r.status_code == 409 and r.json()['code'] == 'confirm_internal' and target in r.json()['detail']
    assert detail(api, tid)['response_requests'] == [] and state(api, tid) == 'investigating'
    assert post(api, tid, 'response-requests', target=target, reason='r', confirm_internal=True).status_code == 201
    d = detail(api, tid)
    assert d['response_requests'][0]['target'] == target
    assert any('재확인' in (h['note'] or '') for h in d['history'] if h['action'] == 'response_request')


@pytest.mark.parametrize('target', ['10.10.10.100', '10.10.10.101', '8.8.8.8'])
def test_attacker_and_public_targets_need_no_confirmation(api, target):
    tid = at_status(api, 'investigating')
    assert post(api, tid, 'response-requests', target=target, reason='r').status_code == 201


def test_response_request_type_and_text_limits(api):
    tid = at_status(api, 'investigating')
    assert post(api, tid, 'response-requests', type='shutdown', target=KALI, reason='r').status_code == 422
    assert post(api, tid, 'response-requests', target=KALI, reason='').status_code == 422
    assert post(api, tid, 'response-requests', target=KALI, reason='x' * 2001).status_code == 422
    assert post(api, tid, 'comments', text='').status_code == 422
    assert post(api, tid, 'comments', text='x' * 4001).status_code == 422
    assert post(api, tid, 'escalate', reason='x' * 2001).status_code == 422


@pytest.mark.parametrize('tid', ['1', 'FE-1-1', "FE-20261106-001'--", 'FE-20261106-1'])
def test_malformed_ticket_id_is_422(api, tid):
    assert api.get(f'/api/tickets/{tid}', headers=AUTH).status_code == 422


def test_unknown_ticket_is_404(api):
    assert api.get('/api/tickets/FE-20261106-999', headers=AUTH).status_code == 404
    assert patch(api, 'FE-20261106-999', title='x').status_code == 404


# ---- auth and CSRF

ROUTES = [('get', '/api/tickets'), ('get', '/api/tickets/stats'), ('get', '/api/tickets/FE-20261106-001'), ('get', '/api/tickets/FE-20261106-001/report'),
          ('post', '/api/tickets'), ('patch', '/api/tickets/FE-20261106-001'), ('patch', '/api/response-requests/1')]
ROUTES += [('post', '/api/tickets/mdr'), ('post', '/api/tickets/FE-20261106-001/mdr-alerts')]
ROUTES += [('post', f'/api/tickets/FE-20261106-001/{a}') for a in ('status', 'comments', 'events', 'response-requests', 'escalate', 'cert-reply', 'close', 'reopen')]

@pytest.mark.parametrize('method,path', ROUTES)
def test_every_route_needs_login(api, method, path):
    assert getattr(api, method)(path).status_code == 401


WRITES = [r for r in ROUTES if r[0] != 'get']

@pytest.mark.parametrize('method,path', WRITES)
def test_every_write_needs_the_request_header(api, method, path):
    assert getattr(api, method)(path, headers=AUTH, json={}).json().get('code') == 'csrf'


@pytest.mark.parametrize('headers', [{'Origin': 'https://evil.test'}, {'Origin': 'null'}, {'Origin': 'http://testserver.evil.test'}, {'Sec-Fetch-Site': 'cross-site'}, {'Sec-Fetch-Site': 'same-site'}])
def test_cross_origin_write_is_403(api, headers):
    tid = create(api)
    r = api.post(f'/api/tickets/{tid}/comments', headers={**WRITE, **headers}, json=dict(text='x'))
    assert r.status_code == 403 and r.json()['code'] == 'csrf'
    assert not [h for h in detail(api, tid)['history'] if h['action'] == 'comment']


def test_same_origin_write_is_accepted(api):
    tid = at_status(api, 'investigating')  # 단계 잠금: 메모는 분석 시작 뒤
    r = api.post(f'/api/tickets/{tid}/comments', headers={**WRITE, 'Origin': 'http://testserver', 'Sec-Fetch-Site': 'same-origin'}, json=dict(text='x'))
    assert r.status_code == 200


def test_browser_preflight_for_a_cross_site_write_is_refused(api):
    r = api.options('/api/tickets', headers={'Origin': 'http://localhost:5173', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'x-fe-request'})
    assert r.status_code == 400


def test_demo_mode_records_nothing(api, monkeypatch):
    tid = create(api)
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    assert api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.rows[1])], title='t', severity='low')).json()['code'] == 'demo_mode'
    assert post(api, tid, 'comments', text='x').json()['code'] == 'demo_mode'
    assert api.get(f'/api/tickets/{tid}/report', headers=AUTH).json()['code'] == 'demo_mode'
    assert api.get('/api/tickets', headers=AUTH).status_code == 200
    assert all('event_key' not in r for r in api.get('/api/events', params=dict(view='parsed'), headers=AUTH).json()['rows'])


# ---- history

def test_full_walk_is_all_in_history_with_actor_and_time(api):
    tid = create(api, recommendation='출발지 차단 유지')  # 단계 잠금: 이관에 권고 조치 필요(생성 때 넣어 이력 불변)
    post(api, tid, 'status', status='investigating', note='확인 시작')
    patch(api, tid, verdict='true_positive', attack_success='blocked', title='SQLi 차단')
    post(api, tid, 'comments', text='메모')
    post(api, tid, 'response-requests', target=KALI, reason='차단 요청')
    post(api, tid, 'escalate', reason='이관 사유')
    api.get(f'/api/tickets/{tid}/report', headers=AUTH)
    post(api, tid, 'cert-reply', text='회신')
    rid = detail(api, tid)['response_requests'][0]['id']
    api.patch(f'/api/response-requests/{rid}', headers=WRITE, json=dict(status='done'))
    post(api, tid, 'close', reason='종결')
    post(api, tid, 'reopen', reason='재개')
    history = detail(api, tid)['history']
    assert [h['action'] for h in history] == ['create', 'attach_event', 'status', 'field', 'field', 'field', 'comment', 'response_request', 'status',
                                              'escalate', 'report_export', 'cert_reply', 'response_update', 'close', 'reopen']
    assert all(h['actor'] == 'analyst' and h['at'].endswith('+09:00') for h in history)
    fields = {h['note']: (h['from_value'], h['to_value']) for h in history if h['action'] == 'field'}
    assert fields == {'verdict': ('pending', 'true_positive'), 'attack_success': ('unknown', 'blocked'), 'title': ('SQLi 시도', 'SQLi 차단')}
    assert [(h['from_value'], h['to_value']) for h in history if h['action'] == 'escalate'] == [('response_requested', 'escalated')]
    assert [h['id'] for h in history] == sorted(h['id'] for h in history)


def test_unchanged_patch_adds_no_history(api):
    tid = create(api)
    before = detail(api, tid)
    assert patch(api, tid, severity='high').status_code == 200
    assert detail(api, tid) == before


def test_change_and_history_commit_together(api, monkeypatch):
    tid = create(api)
    before = detail(api, tid)
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError('disk full')
    monkeypatch.setattr(TicketStore, '_log', staticmethod(broken))
    with TestClient(main.app, raise_server_exceptions=False) as c:
        main.app.state.splunk = api.splunk.client
        r = c.post(f'/api/tickets/{tid}/status', headers=WRITE, json=dict(status='investigating'))
    assert r.status_code == 503 and 'disk full' not in r.text
    monkeypatch.undo()
    conn = sqlite3.connect(api.db)
    assert conn.execute('SELECT status FROM tickets WHERE id=?', (tid,)).fetchone()[0] == before['ticket']['status']
    assert conn.execute('SELECT COUNT(*) FROM ticket_history WHERE ticket_id=?', (tid,)).fetchone()[0] == len(before['history'])
    conn.close()


@pytest.mark.parametrize('sql', ["UPDATE ticket_history SET actor='x'", 'DELETE FROM ticket_history', 'DELETE FROM tickets', 'DELETE FROM ticket_events', 'DELETE FROM response_requests'])
def test_records_cannot_be_deleted_or_history_edited_even_with_sql(api, sql):
    tid = at_status(api, 'response_requested')
    conn = sqlite3.connect(api.db)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql)
    conn.close()
    assert detail(api, tid)['history']


# ---- report

def report(api, tid):
    r = api.get(f'/api/tickets/{tid}/report', headers=AUTH)
    assert r.status_code == 200, r.text
    return r


def test_report_is_a_markdown_download_with_every_section(api):
    tid = at_status(api, 'response_requested')
    patch(api, tid, attack_success='blocked', recommendation='WAF 규칙 강화')
    post(api, tid, 'escalate', reason='침해 여부 판단 요청')
    r = report(api, tid)
    assert r.headers['content-type'].startswith('text/markdown') and 'charset=utf-8' in r.headers['content-type']
    assert r.headers['content-disposition'] == f'''attachment; filename="{tid}-report.md"; filename*=UTF-8''{url_quote(tid + '-침해사고보고서.md')}''' and r.headers['cache-control'] == 'no-store'
    text = r.text
    head = text.split('## 1.')[0]
    assert f'침해사고 보고서 {tid}' in head and '처리 계정: 공용' in head
    positions = [text.index(s) for s in ('## 1. 사고 개요', '## 2. 근거 이벤트', '## 3. 판정·공격 결과', '## 4. 1차 조치', '## 5. 권고 조치', '## 6. CERT 응답', '## 7. 처리 이력')]
    assert positions == sorted(positions)
    assert '판정: 정탐' in text and '공격 결과: 차단됨' in text and '10.10.10.100' in text and '처리 대기' in text
    assert 'WAF 규칙 강화' in text and '침해 여부 판단 요청' in text and 'CUSTOM WEB SQLi' in text and '```text' in text


def test_report_export_is_in_history_with_its_format(api):
    tid = create(api)
    first = report(api, tid).text
    assert '보고서 내보내기' not in first  # recorded after the file is made, so a report never lists itself
    exports = [h for h in detail(api, tid)['history'] if h['action'] == 'report_export']
    assert len(exports) == 1 and exports[0]['to_value'] == 'md' and exports[0]['text'] == '형식: Markdown'
    assert '형식: Markdown' in report(api, tid).text


def test_failed_report_leaves_no_history(api, monkeypatch):
    tid = create(api)
    before = detail(api, tid)['history']
    with monkeypatch.context() as patched:
        patched.setattr('app.ticket_report.render_markdown', lambda report: 1 / 0)
        with TestClient(main.app, raise_server_exceptions=False) as c:
            assert c.get(f'/api/tickets/{tid}/report', headers=AUTH).status_code == 500
    assert detail(api, tid)['history'] == before


def test_report_shows_missing_recommendation_instead_of_inventing_one(api):
    text = report(api, create(api)).text
    assert '## 5. 권고 조치\n\n미입력' in text


def test_report_starts_with_the_document_grade(api):
    assert report(api, create(api)).text.startswith('**문서 등급: 내부용**\n\n# 침해사고 보고서 FE-')


def test_report_times_are_korean_labelled_kst(api):
    tid = create(api)
    text = report(api, tid).text
    assert re.search(r'작성 시각: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(KST\)', text)
    outside_logs = re.sub(r'```text.*?```', '', text, flags=re.S)  # log lines stay exactly as logged
    assert '+09:00' not in outside_logs and not re.search(r'\dT\d', outside_logs)


def test_report_overview_has_first_detection_and_time_to_ticket(api):
    now = int(time.time())
    early, late = row(1, epoch=now - 3725), row(2, epoch=now - 60)
    api.splunk.rows = [early, late]
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(late), key_of(early)], title='t', severity='low'))
    tid = r.json()['ticket']['id']
    text = report(api, tid).text
    expected = datetime.fromtimestamp(now - 3725, KST).strftime('%Y-%m-%d %H:%M:%S')
    assert f'- 최초 탐지 시각: {expected} (KST)' in text
    assert re.search(r'- 접수까지 걸린 시간: 1시간 2분 \d+초', text)


def test_report_history_reads_as_korean_like_the_timeline(api):
    # 단계 잠금: at_status가 공격 결과를 미리 채우므로 같은 순서를 직접 밟는다(권고 조치는 생성 때, 근거 메모 1건 추가).
    tid = create(api, recommendation='출발지 차단 유지')
    post(api, tid, 'status', status='investigating')
    patch(api, tid, verdict='true_positive')
    patch(api, tid, attack_success='blocked', severity='low')
    post(api, tid, 'comments', text='근거 메모')
    post(api, tid, 'response-requests', target=KALI, reason='공격 출발지')
    post(api, tid, 'escalate', reason='판단 요청')
    text = report(api, tid).text
    history = text.split('## 7. 처리 이력')[1].split('## 부록')[0]
    for expected in ('판정: 확인 중 → 정탐', '공격 결과: 미확인 → 차단됨', '심각도: High → Low', '상태: 접수 → 분석 중', '상태: 분석 중 → 대응 요청', '상태: 대응 요청 → CERT 이관 · 판단 요청'):
        assert expected in history, expected
    for english in ('true_positive', 'investigating', 'escalated', 'attack_success', 'response_requested', '| status |'):
        assert english not in history, english
    timeline = [h['text'] for h in detail(api, tid)['history'] if h['action'] == 'field']
    assert '판정: 확인 중 → 정탐' in timeline  # the screen gets the same words


def test_event_key_is_only_in_the_appendix(api):
    tid = create(api)
    key = key_of(api.splunk.rows[0])
    text = report(api, tid).text
    body, appendix = text.split('## 부록. 근거 이벤트 키')
    assert key not in body and key in appendix
    attach = body.split('## 7. 처리 이력')[1]
    assert re.search(r'근거 추가 \| \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(KST\) · Suricata · Drop[^·|]* · CUSTOM WEB SQLi', attach)


def test_request_section_says_when_the_state_is_from(api):
    text = report(api, at_status(api, 'response_requested')).text
    section = text.split('## 4. 1차 조치')[1].split('## 5.')[0]
    assert '보고서 작성 시각 기준 상태' in section and '처리 대기' in section


def test_brackets_and_plain_punctuation_stay_as_written(api):
    written = '[긴급] 침해 판단 [#12] a+b > c (d) snake_case 100% & 1. 번호'
    tid = at_status(api, 'investigating')
    post(api, tid, 'escalate', reason=written)
    assert detail(api, tid)['ticket']['escalation_reason'] == written
    text = report(api, tid).text
    assert f'> {written}' in text and '\\[' not in text and '\\(' not in text and '\\+' not in text and '\\_' not in text and '\\>' not in text


def test_log_text_cannot_become_markdown_structure(api):
    api.splunk.rows[0] = row(0, raw='GET /?x=``` \n# forged heading\n```')
    tid = create(api, summary='| a | b |\n# 가짜 제목\n- 가짜 목록\n> 가짜 인용\n<img src=x onerror=alert(1)>')
    patch(api, tid, title='제목 [링크](http://evil.test) | `코드`')
    text = report(api, tid).text
    assert '````text\nGET /?x=```' in text
    outside_logs = re.sub(r'````text.*?````', '', text, flags=re.S)
    assert not [l for l in outside_logs.splitlines() if l.startswith('# ') and '침해사고 보고서' not in l]
    assert '> \\# 가짜 제목' in text and '> \\- 가짜 목록' in text and '> \\> 가짜 인용' in text
    assert not re.search(r'(?<!\\)<img', text) and '\\<img' in text
    assert '[링크](' not in text and '[링크]\\(http' in text
    assert '제목 [링크]\\(http://evil.test) \\| `코드`' in text.split('## 6.')[1]


def test_report_helpers():
    assert inline('a|b\nc') == 'a|b c' and inline(None) == '—' and cell('a|b') == 'a\\|b'
    assert quote('') == '미입력' and quote('- x\n1. y') == '> \\- x\n>\n> \\1. y'
    assert fenced('a````b').startswith('`````text\n')
    assert duration_text(3725) == '1시간 2분 5초' and duration_text(0) == '0초' and duration_text(90061) == '1일 1시간 1분 1초'


def pdf_text(content):
    pages = pypdf.PdfReader(io.BytesIO(content)).pages
    return [page.extract_text() for page in pages]


def compact(text):
    return re.sub(r'\s+', '', text)


def full_ticket(api):
    tid = at_status(api, 'response_requested')
    patch(api, tid, attack_success='blocked', recommendation='웹 규칙 [점검] a+b', assignee='홍길동')
    post(api, tid, 'escalate', reason='[긴급] 침해 판단 요청 <b>태그</b> & 기호')
    return tid


def test_pdf_download_is_a_real_pdf_with_korean_text(api):
    tid = full_ticket(api)
    r = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH)
    assert r.status_code == 200 and r.content.startswith(b'%PDF-') and r.headers['content-type'] == 'application/pdf'
    assert url_quote(tid + '-침해사고보고서.pdf') in r.headers['content-disposition'] and r.headers['cache-control'] == 'no-store'
    text = compact(''.join(pdf_text(r.content)))
    for expected in ('문서등급:내부용', '침해사고보고서' + tid, '처리계정:공용', '사고개요', '판정:정탐', '공격결과:차단됨', '보고서작성시각기준상태', '부록.근거이벤트키'):
        assert expected in text, expected


def test_pdf_and_markdown_carry_the_same_values(api):
    tid = full_ticket(api)
    record = detail(api, tid)
    values = ticket_report.build_report(record, record['ticket']['updated_at'])
    pdf = compact(''.join(pdf_text(ticket_pdf.render_pdf(values))))
    md = compact(ticket_report.render_markdown(values)).replace('\\', '')
    wanted = [str(v) for _, v in values['overview'] if v] + [values['verdict'], values['attack_result'], values['recommendation'], values['escalation_reason']]
    wanted += [str(v) for row in values['requests'] + values['history'] + values['keys'] + values['events'] for v in row if v not in (None, '')]
    wanted += [log['text'] for log in values['raw_logs']]
    for value in wanted:
        assert compact(value) in pdf, value
        assert compact(value) in md, value


def cert_section(text):
    return text.split('## 6. CERT 응답')[1].split('## 7. 처리 이력')[0]


def pdf_report(api, tid):
    content = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH).content
    return compact(''.join(pdf_text(content)))


def test_cert_section_says_no_record_until_there_is_one(api):
    tid = full_ticket(api)
    section = cert_section(report(api, tid).text)
    assert section.count('기록 없음') == 2 and '회신 기록 시각' not in section
    pdf = pdf_report(api, tid)
    assert compact('6. CERT 응답') in pdf and pdf.split(compact('6. CERT 응답'))[1].split(compact('7. 처리 이력'))[0].count('기록없음') == 2


def test_cert_section_has_the_ack_and_the_recorded_reply_time(api):
    tid = full_ticket(api)
    post(api, tid, 'cert-ack', received_by='홍길동', note='메일로 접수')
    post(api, tid, 'cert-reply', text='조치 완료')
    ticket = detail(api, tid)['ticket']
    section = cert_section(report(api, tid).text)
    assert '- 담당자: 홍길동' in section and f"- 접수 시각: {ticket['cert_ack_at'][:19].replace('T', ' ')} (KST)" in section and '- 메모: 메일로 접수' in section
    assert f"- 회신 기록 시각: {ticket['cert_reply_at'][:19].replace('T', ' ')} (KST)" in section and '> 조치 완료' in section
    pdf = pdf_report(api, tid)
    for value in ('담당자:홍길동', '메모:메일로접수', '회신기록시각:', '조치완료'):
        assert value in pdf, value


def test_ack_without_a_note_says_no_record_for_the_note_only(api):
    tid = full_ticket(api)
    post(api, tid, 'cert-ack', received_by='홍길동')
    section = cert_section(report(api, tid).text)
    assert '- 메모: 기록 없음' in section and section.count('기록 없음') == 2  # the note, and the reply not yet received


@pytest.mark.parametrize('length', [301, 4000])
def test_a_long_reply_is_whole_in_the_section_and_short_in_the_history(api, length):
    tid = full_ticket(api)
    filler = '회신전문' * 1000
    reply = '첫줄표시' + filler[:length - 8] + '끝줄표시'
    assert len(reply) == length
    assert post(api, tid, 'cert-reply', text=reply).status_code == 200
    text = report(api, tid).text
    assert reply in cert_section(text)
    history = text.split('## 7. 처리 이력')[1].split('## 부록')[0]
    assert reply not in history and '첫줄표시' in history and '…' in history
    # A reply longer than a page has the page header and number in the middle of the extracted text.
    pdf = re.sub(r'\d+/\d+', '', re.sub(rf'내부용·{tid}작성[\d:-]+\(KST\)', '', pdf_report(api, tid)))
    assert compact(reply) in pdf


def test_a_reply_cannot_add_a_section_to_the_report(api):
    tid = full_ticket(api)
    post(api, tid, 'cert-reply', text='## 7. 처리 이력\n<b>x</b>')
    text = report(api, tid).text
    assert text.count('\n## 7. 처리 이력') == 1 and '> \\## 7. 처리 이력' in text and '\\<b>' in text


def test_pdf_shows_markup_in_values_as_text_and_every_page_has_header_and_number(api):
    api.splunk.rows[0] = row(0, raw='<para>&amp;<script>alert(1)</script> ' + 'x' * 3000)
    tid = create(api, summary='<font color="red">빨강</font> <br/> &')
    post(api, tid, 'status', status='investigating')  # 단계 잠금: 메모는 분석 시작 뒤
    for n in range(1, 40):
        post(api, tid, 'comments', text=f'메모 {n} ' * 30)
    content = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH).content
    pages = pdf_text(content)
    assert len(pages) > 2
    joined = compact(''.join(pages))
    assert compact('<para>&amp;<script>alert(1)</script>') in joined and compact('<font color="red">빨강</font> <br/> &') in joined
    for number, page in enumerate(pages, 1):
        assert '내부용' in page and tid in page and '작성' in page and f'{number} / {len(pages)}' in page


def test_pdf_long_history_table_repeats_its_head(api):
    tid = create(api)
    post(api, tid, 'status', status='investigating')  # 단계 잠금: 메모는 분석 시작 뒤
    for n in range(120):
        post(api, tid, 'comments', text=f'메모 {n}')
    pages = pdf_text(api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH).content)
    assert sum('내용' in page and '계정' in page and '동작' in page for page in pages) >= 2


def test_pdf_survives_the_longest_allowed_values(api):
    tid = at_status(api, 'investigating')
    post(api, tid, 'response-requests', target=KALI, reason='긴사유' * 666)
    post(api, tid, 'comments', text='x' * 4000)
    patch(api, tid, recommendation='권고' * 2000)
    post(api, tid, 'escalate', reason='사유' * 1000)
    assert api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH).content.startswith(b'%PDF-')


FILTERLOG_LINE = ('2026-11-06T10:00:00+09:00 fiveeyes-pfsense filterlog[30851]: 4,,,1000000103,em0,match,block,in,4,0x0,,64,51234,0,DF,6,tcp,60,'
                  '10.10.10.100,10.10.10.128,35344,80,0,S,1520734120,,64240,,mss;sackOK;TS;nop;wscale,'
                  + ','.join(f'192.168.{n}.{200 + n}' for n in range(16)))
IPV4 = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}')


def section(text, start, end):
    """Text between two headings, matched with any spacing, but the body itself is left as extracted: no compact()."""
    return re.split(end, re.split(start, text, maxsplit=1)[1], maxsplit=1)[0]


def test_pdf_log_wrap_breaks_only_after_a_space_or_a_comma():
    measure = lambda s: 4.0 * len(s)
    lines = ticket_pdf.wrap_log(FILTERLOG_LINE, measure, 200)
    assert len(lines) > 3 and all(measure(line) <= 200 for line in lines)
    position = 0
    for line in lines:
        start = FILTERLOG_LINE.index(line, position)
        assert FILTERLOG_LINE[position:start].strip() == ''
        position = start + len(line)
        assert line.endswith(',') or FILTERLOG_LINE[position:position + 1] in ('', ' '), line
    assert position == len(FILTERLOG_LINE)
    for ip in IPV4.findall(FILTERLOG_LINE):
        assert any(re.search(rf'(?<![\d.]){re.escape(ip)}(?![\d.])', line) for line in lines), ip
    # A run with no space or comma is cut by character only because nothing else fits.
    assert ticket_pdf.wrap_log('x' * 100, measure, 40) == ['x' * 10] * 10
    assert ticket_pdf.wrap_log('a\x00b\r\nc\td\n\n', measure, 200) == ['a b', 'c d']
    assert ticket_pdf.wrap_log('', measure, 200) == []


def test_pdf_summary_drops_blank_lines_only_in_the_pdf():
    assert ticket_pdf.without_blank_lines('첫 줄\n\n  \r\n둘째 줄\n') == '첫 줄\n둘째 줄'
    assert ticket_pdf.without_blank_lines('') == '' and ticket_pdf.without_blank_lines(None) == ''
    assert quote('첫 줄\n\n둘째 줄') == '> 첫 줄\n>\n> \n>\n> 둘째 줄'


def test_pdf_evidence_table_has_fixed_widths_and_keeps_addresses_and_times_whole(api):
    api.splunk.rows[0] = dict(row(0, raw='a line without any address'), n_src='255.255.255.255', n_dst='192.168.20.10')
    tid = create(api)
    record = detail(api, tid)
    values = ticket_report.build_report(record, record['ticket']['updated_at'])
    width = 510.24
    headers, rows, widths = ticket_pdf.event_columns(values['event_headers'], values['events'], width)
    assert headers == [h for h in values['event_headers'] if h != '인덱스'] and len(rows[0]) == len(headers)
    assert abs(sum(widths) - width) < 0.01 and widths[headers.index('시그니처')] > 90
    assert '| 시각 | 인덱스 | 엔진 |' in ticket_report.render_markdown(values)
    text = ''.join(pdf_text(ticket_pdf.render_pdf(values)))
    usable = ticket_pdf.EVENT_WIDTHS['출발지'] - 2 * ticket_pdf.CELL_PADDING
    assert pdfmetrics.stringWidth('255.255.255.255', ticket_pdf.REGULAR, 7.5) <= usable
    table = section(text, r'근거\s*이벤트\s*\(1건\)', r'원본\s*로그')
    day, clock = values['events'][0][0].split()[:2]
    for whole in ('255.255.255.255', '192.168.20.10', day, clock, '1000101'):
        assert whole in table, whole
    assert 'fiveeyes_ids' not in table


def test_pdf_raw_log_keeps_every_address_whole(api):
    api.splunk.rows[0] = row(0, raw=FILTERLOG_LINE, index='fiveeyes_fw')
    tid = create(api)
    text = ''.join(pdf_text(api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH).content))
    log = section(text, r'원본\s*로그', r'3\.\s*판정')
    assert compact(FILTERLOG_LINE) in compact(log)
    for ip in IPV4.findall(FILTERLOG_LINE):
        assert re.search(rf'(?<![\d.]){re.escape(ip)}(?![\d.])', log), ip


def test_pdf_holds_no_secret(api, monkeypatch):
    token, password = 'splunk-token-sentinel-1234', 'splunk-password-sentinel-5678'
    monkeypatch.setattr(main.settings, 'splunk_token', token)
    monkeypatch.setattr(main.settings, 'splunk_password', password)
    tid = full_ticket(api)
    r = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH)
    md = api.get(f'/api/tickets/{tid}/report', headers=AUTH).text
    text = ''.join(pdf_text(r.content))
    for secret in (token, password, PASSWORD):
        assert secret not in text and secret.encode() not in r.content and secret not in md


def test_export_history_records_the_format(api):
    tid = create(api)
    api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH)
    api.get(f'/api/tickets/{tid}/report', params=dict(format='md'), headers=AUTH)
    assert [(h['to_value'], h['text']) for h in detail(api, tid)['history'] if h['action'] == 'report_export'] == [('pdf', '형식: PDF'), ('md', '형식: Markdown')]


def test_older_export_without_a_format_says_so():
    assert history_text(dict(action='report_export', from_value=None, to_value=None, note=None), {}) == '형식 미기록'


def test_unknown_report_format_is_422(api):
    assert api.get(f'/api/tickets/{create(api)}/report', params=dict(format='docx'), headers=AUTH).status_code == 422


def test_failed_pdf_says_so_and_leaves_no_history(api, monkeypatch):
    tid = create(api)
    before = detail(api, tid)['history']
    with monkeypatch.context() as patched:
        patched.setattr('app.ticket_pdf.render_pdf', lambda report: 1 / 0)
        r = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH)
    assert r.status_code == 503 and r.json()['code'] == 'pdf_failed' and 'Markdown' in r.json()['detail']
    assert detail(api, tid)['history'] == before


def test_bundled_fonts_and_license_are_there():
    folder = Path(ticket_pdf.FONT_DIR)
    assert (folder / 'NotoSansKR-Regular.ttf').stat().st_size > 1_000_000 and (folder / 'NotoSansKR-Bold.ttf').stat().st_size > 1_000_000
    assert 'SIL Open Font License' in (folder / 'OFL.txt').read_text(encoding='utf8')


# ---- escalation tracking

def escalations(api):
    return api.get('/api/escalations', headers=AUTH).json()


def set_time(api, tid, **columns):
    """Moves stored times back, the way time passing would."""
    conn = sqlite3.connect(api.db)
    conn.execute(f"UPDATE tickets SET {', '.join(k + '=?' for k in columns)} WHERE id=?", (*columns.values(), tid))
    conn.commit()
    conn.close()


def ago(**delta):
    return (datetime.now(KST) - timedelta(**delta)).isoformat(timespec='seconds')


def test_escalation_status_page_groups_in_order(api):
    waiting = at_status(api, 'escalated')
    acked = at_status(api, 'escalated')
    post(api, acked, 'cert-ack', received_by='CERT 담당')
    replied = at_status(api, 'escalated')
    post(api, replied, 'cert-reply', text='회신')
    closed = at_status(api, 'escalated')
    post(api, closed, 'close', reason='처리')
    create(api)  # never escalated
    at_status(api, 'closed')  # closed without escalating
    body = escalations(api)
    assert body['stages'] == ['ack_wait', 'acked', 'replied', 'closed']
    assert {r['id']: r['stage'] for r in body['rows']} == {waiting: 'ack_wait', acked: 'acked', replied: 'replied', closed: 'closed'}
    assert body['summary']['waiting_reply'] == 2 and body['summary']['ack_wait'] == 1  # waiting counts everything without a reply
    assert api.get('/api/tickets/stats', headers=AUTH).json()['escalations_waiting'] == 2
    assert api.get('/api/escalations').status_code == 401


def test_elapsed_time_runs_until_the_answer_and_is_in_kst(api):
    tid = at_status(api, 'escalated')
    set_time(api, tid, escalated_at=ago(minutes=90))
    row = escalations(api)['rows'][0]
    assert 5395 <= row['elapsed_seconds'] <= 5410 and row['escalated_at'].endswith('+09:00')
    summary = escalations(api)['summary']
    assert 5395 <= summary['oldest_waiting_seconds'] <= 5410
    post(api, tid, 'cert-reply', text='회신')
    set_time(api, tid, cert_reply_at=ago(minutes=30))
    first = escalations(api)['rows'][0]['elapsed_seconds']
    assert 3595 <= first <= 3610  # stopped at the reply
    time.sleep(1.1)
    assert escalations(api)['rows'][0]['elapsed_seconds'] == first
    assert escalations(api)['summary']['oldest_waiting_seconds'] is None


@pytest.mark.parametrize('minutes,overdue', [(29, False), (31, True)])
def test_wait_over_the_limit_is_flagged(api, minutes, overdue):
    tid = at_status(api, 'escalated')
    set_time(api, tid, escalated_at=ago(minutes=minutes))
    body = escalations(api)
    assert body['wait_minutes'] == 30 and body['rows'][0]['overdue'] is overdue and body['summary']['overdue'] == int(overdue)
    assert api.get(f'/api/tickets/{tid}', headers=AUTH).json()['escalation']['overdue'] is overdue


def test_answered_or_closed_is_not_flagged(api):
    replied = at_status(api, 'escalated')
    post(api, replied, 'cert-reply', text='회신')
    set_time(api, replied, escalated_at=ago(hours=5), cert_reply_at=ago(hours=1))
    closed = at_status(api, 'escalated')
    post(api, closed, 'close', reason='r')
    set_time(api, closed, escalated_at=ago(hours=5))
    assert not [r for r in escalations(api)['rows'] if r['overdue']]


def test_wait_limit_comes_from_the_setting(api, monkeypatch):
    monkeypatch.setattr(main.settings, 'escalation_wait_minutes', 5)
    with TestClient(main.app) as c:
        assert c.get('/api/escalations', headers=AUTH).json()['wait_minutes'] == 5
    assert main.Settings.model_fields['escalation_wait_minutes'].default == 30


def test_only_recently_closed_escalations_are_listed(api):
    recent, old = at_status(api, 'escalated'), at_status(api, 'escalated')
    post(api, recent, 'close', reason='r')
    post(api, old, 'close', reason='r')
    set_time(api, recent, closed_at=ago(days=6))
    set_time(api, old, closed_at=ago(days=8))
    assert [r['id'] for r in escalations(api)['rows']] == [recent]


def test_block_request_counts_are_shown(api):
    tid = at_status(api, 'response_requested')
    post(api, tid, 'response-requests', target='8.8.8.8', reason='r')
    rid = detail(api, tid)['response_requests'][0]['id']
    api.patch(f'/api/response-requests/{rid}', headers=WRITE, json=dict(status='done'))
    post(api, tid, 'escalate', reason='r')
    row = escalations(api)['rows'][0]
    assert row['requests_total'] == 2 and row['requests_open'] == 1


def test_escalate_ack_reply_close_history_order(api):
    tid = at_status(api, 'investigating')
    post(api, tid, 'escalate', reason='판단 요청')
    assert post(api, tid, 'cert-ack', received_by='홍길동', note='접수함').status_code == 200
    post(api, tid, 'cert-reply', text='조치 완료')
    post(api, tid, 'close', reason='종결')
    d = detail(api, tid)
    steps = [h['action'] for h in d['history'] if h['action'] in ('escalate', 'cert_ack', 'cert_reply', 'close')]
    assert steps == ['escalate', 'cert_ack', 'cert_reply', 'close']
    ack = next(h for h in d['history'] if h['action'] == 'cert_ack')
    assert ack['to_value'] == '홍길동' and ack['text'].startswith('접수자: 홍길동 · ') and ack['text'].endswith(' · 접수함') and '(KST)' in ack['text']
    assert d['ticket']['status'] == 'closed' and d['ticket']['cert_ack_by'] == '홍길동'


def test_ack_is_a_step_inside_escalated_not_a_status(api):
    tid = at_status(api, 'escalated')
    post(api, tid, 'cert-ack', received_by='a')
    d = detail(api, tid)
    assert d['ticket']['status'] == 'escalated' and d['escalation']['stage'] == 'acked'
    assert post(api, tid, 'close', reason='r').status_code == 200


@pytest.mark.parametrize('status', ['new', 'investigating', 'response_requested', 'closed'])
def test_ack_only_while_escalated(api, status):
    r = post(api, at_status(api, status), 'cert-ack', received_by='a')
    assert r.status_code == 409 and r.json()['code'] == 'invalid_transition'


def test_ack_time_rules(api):
    tid = at_status(api, 'escalated')
    assert post(api, tid, 'cert-ack', received_by='').status_code == 422
    assert post(api, tid, 'cert-ack', received_by='a', received_at='nope').status_code == 422
    assert post(api, tid, 'cert-ack', received_by='a', extra='x').status_code == 422
    before = (datetime.now(KST) - timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M')
    assert post(api, tid, 'cert-ack', received_by='a', received_at=before).json()['code'] == 'invalid_ack_time'
    later = (datetime.now(KST) + timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M')
    assert post(api, tid, 'cert-ack', received_by='a', received_at=later).json()['code'] == 'invalid_ack_time'
    set_time(api, tid, escalated_at=ago(hours=3))
    r = post(api, tid, 'cert-ack', received_by='a', received_at=before)  # no offset: read as KST, whatever the browser's zone
    assert r.status_code == 200 and detail(api, tid)['ticket']['cert_ack_at'] == before + ':00+09:00'


def test_ack_can_be_corrected_and_history_keeps_both(api):
    tid = at_status(api, 'escalated')
    post(api, tid, 'cert-ack', received_by='처음')
    post(api, tid, 'cert-ack', received_by='다음')
    acks = [h for h in detail(api, tid)['history'] if h['action'] == 'cert_ack']
    assert [(h['from_value'], h['to_value']) for h in acks] == [(None, '처음'), ('처음', '다음')]


def test_corrected_reply_does_not_restart_the_clock(api):
    tid = at_status(api, 'escalated')
    post(api, tid, 'cert-reply', text='처음')
    set_time(api, tid, cert_reply_at=ago(minutes=9))
    stored = detail(api, tid)['ticket']['cert_reply_at']
    post(api, tid, 'cert-reply', text='고침')
    assert detail(api, tid)['ticket']['cert_reply_at'] == stored


def test_new_escalation_starts_over_and_history_keeps_the_old_one(api):
    tid = at_status(api, 'escalated')
    post(api, tid, 'cert-ack', received_by='이전')
    post(api, tid, 'cert-reply', text='이전 회신')
    post(api, tid, 'close', reason='r')
    assert escalations(api)['rows'][0]['stage'] == 'closed'
    post(api, tid, 'reopen', reason='추가 경보')
    assert detail(api, tid)['escalation'] is None and escalations(api)['rows'] == []  # reopened: not an escalation now
    post(api, tid, 'comments', text='재개 뒤 근거')  # 단계 잠금(D4): 재개 뒤 이관에는 새 메모 필요
    post(api, tid, 'escalate', reason='다시')
    d = detail(api, tid)
    t = d['ticket']
    assert t['cert_ack_at'] is None and t['cert_reply'] is None and t['cert_reply_at'] is None and d['escalation']['stage'] == 'ack_wait'
    assert '이전 회신' in [h['to_value'] for h in d['history']] and '이전' in [h['to_value'] for h in d['history']]


def test_ack_reaches_both_report_formats(api):
    tid = at_status(api, 'escalated')
    post(api, tid, 'cert-ack', received_by='홍길동', note='확인')
    md = report(api, tid).text
    assert re.search(r'- CERT 접수 확인: 홍길동 · \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(KST\) · 확인', md) and re.search(r'- 이관 시각: \d{4}', md)
    assert 'CERT 접수 확인 | 접수자: 홍길동' in md.split('## 6.')[1]
    pdf = compact(''.join(pdf_text(api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH).content)))
    assert compact('CERT 접수 확인: 홍길동') in pdf


def test_migration_fills_times_from_history(tmp_path):
    only_first = tmp_path / 'first'
    only_first.mkdir()
    write_migration(only_first, '0001_init.sql', (MIGRATIONS_DIR / '0001_init.sql').read_text(encoding='utf8'))
    data = tmp_path / 'data'
    old = TicketStore(data, only_first)
    old.migrate()
    conn = sqlite3.connect(old.path)
    conn.execute("INSERT INTO tickets (id, title, severity, status, verdict, created_by, cert_reply, created_at, updated_at) VALUES ('FE-1', 't', 'low', 'closed', 'true_positive', 'a', '회신 2', 'c', 'u'), ('FE-2', 't', 'low', 'new', 'pending', 'a', NULL, 'c', 'u')")
    rows = [('FE-1', 'E1', 'escalate'), ('FE-1', 'R1', 'cert_reply'), ('FE-1', 'E2', 'escalate'), ('FE-1', 'R2', 'cert_reply'), ('FE-2', 'x', 'comment')]
    conn.executemany("INSERT INTO ticket_history (ticket_id, at, actor, action) VALUES (?, ?, 'a', ?)", rows)
    conn.commit()
    conn.close()
    new = TicketStore(data)
    assert new.migrate() == 4
    conn = sqlite3.connect(new.path)
    assert conn.execute("SELECT escalated_at, cert_reply_at, cert_ack_at, updated_at FROM tickets WHERE id='FE-1'").fetchone() == ('E2', 'R1', None, 'u')
    assert conn.execute("SELECT escalated_at, cert_reply_at FROM tickets WHERE id='FE-2'").fetchone() == (None, None)
    assert conn.execute('SELECT COUNT(*) FROM ticket_history').fetchone()[0] == 5
    conn.close()
    assert [p.name.startswith('soc-before-v2') for p in (data / 'backups').iterdir()] == [True]


# ---- list and stats

def test_list_filters_and_pages(api):
    first, second = create(api, 0, summary='hello_world'), create(api, 1)
    patch(api, second, severity='critical', assignee='민혁')
    get = lambda **p: api.get('/api/tickets', params=p, headers=AUTH).json()
    assert get()['total'] == 2 and get()['rows'][0]['id'] == second
    assert [r['id'] for r in get(severity='critical')['rows']] == [second]
    assert [r['id'] for r in get(assignee='민혁')['rows']] == [second]
    assert [r['id'] for r in get(q='hello_world')['rows']] == [first]
    assert get(q='hello%world')['total'] == 0  # wildcards are literal
    assert get(q="' OR 1=1 --")['total'] == 0
    assert get(status='new', verdict='pending')['total'] == 2 and get(status='closed')['total'] == 0
    page = get(limit=1)
    assert page['has_more'] and len(page['rows']) == 1 and not get(limit=1, offset=1)['has_more']
    assert get(earliest='2000-01-01T00:00:00', latest='2000-01-02T00:00:00')['total'] == 0
    now = int(time.time())
    assert get(earliest=str(now - 60), latest=str(now + 60))['total'] == 2
    for bad in (dict(status='x'), dict(limit=101), dict(verdict='x'), dict(earliest='nope')):
        assert api.get('/api/tickets', params=bad, headers=AUTH).status_code == 422


def test_stats_with_no_tickets_has_no_invented_numbers(api):
    s = api.get('/api/tickets/stats', headers=AUTH).json()
    assert s['open_total'] == 0 and s['closed_total'] == 0 and s['avg_close_seconds'] is None and set(s['by_status']) == {'new', 'investigating', 'response_requested', 'escalated', 'closed'}


def test_stats_count_open_and_closed(api):
    at_status(api, 'new')
    tid = at_status(api, 'closed')
    critical = create(api)
    patch(api, critical, severity='critical')
    s = api.get('/api/tickets/stats', headers=AUTH).json()
    assert s['by_status']['new'] == 2 and s['by_status']['closed'] == 1 and s['open_total'] == 2 and s['closed_total'] == 1
    assert s['open_by_severity'] == dict(critical=1, high=1, medium=0, low=0) and s['open_critical_high'] == 2
    assert s['avg_close_seconds'] is not None and s['avg_close_seconds'] >= 0
    post(api, tid, 'reopen', reason='r')
    assert api.get('/api/tickets/stats', headers=AUTH).json()['avg_close_seconds'] is None


# ---- P6-8 관제 종결(SOC close)

def test_escalated_ticket_is_soc_closed_not_open_in_stats(api):
    at_status(api, 'escalated')
    at_status(api, 'new')
    s = api.get('/api/tickets/stats', headers=AUTH).json()
    # 이관(escalated)은 관제 종결 — 열린 티켓에서 빠지고, 종결 수·평균에 들어간다.
    assert s['by_status']['escalated'] == 1 and s['open_total'] == 1  # only the 'new' ticket is SOC-open
    assert s['closed_total'] == 1 and s['avg_close_seconds'] is not None and s['avg_close_seconds'] >= 0
    assert s['escalations_waiting'] == 1 and s['open_critical_high'] == 1  # the open 'new' is high


def test_list_carries_soc_fields(api):
    esc = at_status(api, 'escalated')
    closed = at_status(api, 'closed')
    newt = at_status(api, 'new')
    rows = {r['id']: r for r in api.get('/api/tickets', headers=AUTH).json()['rows']}
    assert rows[esc]['soc_close_kind'] == 'escalated' and rows[esc]['soc_open'] is False and rows[esc]['soc_duration_sec'] >= 0
    assert rows[closed]['soc_close_kind'] == 'closed' and rows[closed]['soc_open'] is False
    assert rows[newt]['soc_open'] is True and rows[newt]['soc_closed_at'] is None and rows[newt]['soc_close_kind'] is None


def test_closed_after_escalation_keeps_the_cert_kind(api):
    tid = at_status(api, 'escalated')
    post(api, tid, 'close', reason='처리')
    row = {r['id']: r for r in api.get('/api/tickets', headers=AUTH).json()['rows']}[tid]
    assert row['soc_close_kind'] == 'escalated' and state(api, tid) == 'closed'  # CERT 완료가 관제 종결 시각을 옮기지 않는다
    s = api.get('/api/tickets/stats', headers=AUTH).json()
    assert s['open_total'] == 0 and s['closed_total'] == 1


def test_soc_kind_filter_does_not_change_the_status_filter(api):
    esc = at_status(api, 'escalated')
    closed = at_status(api, 'closed')
    newt = at_status(api, 'new')
    get = lambda **p: api.get('/api/tickets', params=p, headers=AUTH).json()
    assert {r['id'] for r in get(soc_kind='escalated')['rows']} == {esc} and get(soc_kind='escalated')['total'] == 1
    assert {r['id'] for r in get(soc_kind='closed')['rows']} == {closed} and get(soc_kind='closed')['total'] == 1
    # Adding the soc_kind parameter must not change the existing status/all results.
    assert {r['id'] for r in get(status='escalated')['rows']} == {esc}
    assert {r['id'] for r in get(status='closed')['rows']} == {closed}
    assert {r['id'] for r in get()['rows']} == {esc, closed, newt} and get()['total'] == 3


def test_detail_carries_soc_fields(api):
    tid = at_status(api, 'escalated')
    t = detail(api, tid)['ticket']
    assert t['soc_close_kind'] == 'escalated' and t['soc_open'] is False and t['soc_duration_sec'] >= 0


def test_stats_counts_by_soc_close_kind(api):
    # 목록 탭 숫자용: 이관 뒤 CERT 완료된 건은 CERT 이관 쪽, 이관 없이 종결한 건은 종결 쪽으로 센다.
    done = at_status(api, 'escalated')
    post(api, done, 'close', reason='처리')  # escalated → closed, 여전히 CERT 이관 구분
    at_status(api, 'escalated')               # escalated, CERT 이관 구분
    at_status(api, 'closed')                  # 이관 없이 종결 → 종결 구분
    at_status(api, 'new')
    s = api.get('/api/tickets/stats', headers=AUTH).json()
    assert s['soc_by_kind'] == {'escalated': 2, 'closed': 1}
    assert s['closed_total'] == 3 and s['open_total'] == 1
    # by_status(원시 상태)는 그대로.
    assert s['by_status']['closed'] == 2 and s['by_status']['escalated'] == 1 and s['by_status']['new'] == 1


def test_list_counts_open_block_requests(api):
    # 이관하면서 처리 대기(requested) 차단 요청이 남은 티켓 (T-9). 이관은 열린 요청이 있어도 막지 않는다.
    waiting_req = create(api)
    post(api, waiting_req, 'status', status='investigating')
    patch(api, waiting_req, verdict='true_positive', attack_success='attempted', recommendation='출발지 차단')  # 단계 잠금: 이관 필수 항목
    post(api, waiting_req, 'comments', text='근거 메모')
    post(api, waiting_req, 'response-requests', target=KALI, reason='출발지 차단')
    assert post(api, waiting_req, 'escalate', reason='이관').status_code == 200
    no_req = at_status(api, 'escalated')  # escalated, 요청 없음
    rows = lambda: {r['id']: r for r in api.get('/api/tickets', headers=AUTH).json()['rows']}
    r = rows()
    assert r[waiting_req]['open_response_requests'] == 1 and r[waiting_req]['soc_close_kind'] == 'escalated'
    assert r[no_req]['open_response_requests'] == 0
    # 처리하면 0이 된다.
    rid = detail(api, waiting_req)['response_requests'][0]['id']
    assert api.patch(f'/api/response-requests/{rid}', headers=WRITE, json=dict(status='done')).status_code == 200
    assert rows()[waiting_req]['open_response_requests'] == 0
    # 기존 status·soc_kind 필터 결과는 그대로.
    get = lambda **p: {x['id'] for x in api.get('/api/tickets', params=p, headers=AUTH).json()['rows']}
    assert get(status='escalated') == {waiting_req, no_req} and get(soc_kind='escalated') == {waiting_req, no_req}


# ---- storage

def test_id_format_and_daily_numbers(api):
    ids = [create(api), create(api)]
    assert re.fullmatch(r'FE-\d{8}-001', ids[0]) and ids[1].endswith('-002')
    conn = sqlite3.connect(api.db)
    assert conn.execute('PRAGMA journal_mode').fetchone()[0] == 'wal'
    assert conn.execute('SELECT MAX(version) FROM schema_version').fetchone()[0] == 4
    conn.close()


def test_foreign_keys_are_enforced_on_app_connections(tmp_path):
    store = TicketStore(tmp_path)
    store.migrate()
    conn = store._connect()
    assert conn.execute('PRAGMA foreign_keys').fetchone()[0] == 1
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO ticket_history (ticket_id, at, actor, action) VALUES ('none', 'x', 'x', 'x')")
    conn.close()


def test_data_survives_a_service_restart(api, monkeypatch):
    tid = at_status(api, 'escalated')
    expected = detail(api, tid)
    with TestClient(main.app) as c:
        assert detail(c, tid) == expected


def write_migration(folder, name, sql):
    (folder / name).write_text(sql, encoding='utf8')


def insert_ticket(store, tid='FE-1'):
    """A ticket row by raw SQL: these migration tests run against a synthetic schema lineage, so store.create()
    (which reads back the full current schema) does not apply. Only that a row survives the migration matters here."""
    conn = sqlite3.connect(store.path)
    conn.execute("INSERT INTO tickets (id, title, severity, created_by, created_at, updated_at) VALUES (?, 't', 'low', 'analyst', 'c', 'u')", (tid,))
    conn.commit()
    conn.close()


@pytest.fixture
def migrations(tmp_path):
    folder = tmp_path / 'migrations'
    folder.mkdir()
    write_migration(folder, '0001_init.sql', (MIGRATIONS_DIR / '0001_init.sql').read_text(encoding='utf8'))
    return folder


def test_new_migration_backs_up_first_and_keeps_data(tmp_path, migrations):
    data = tmp_path / 'data'
    store = TicketStore(data, migrations)
    assert store.migrate() == 1
    insert_ticket(store)
    write_migration(migrations, '0002_add_note.sql', 'ALTER TABLE tickets ADD COLUMN extra TEXT;')
    assert store.migrate() == 2 and store.schema_version() == 2
    assert store.list()['total'] == 1
    backups = list((data / 'backups').iterdir())
    assert len(backups) == 1 and 'before-v2' in backups[0].name
    conn = sqlite3.connect(backups[0])
    assert conn.execute('SELECT COUNT(*) FROM tickets').fetchone()[0] == 1
    assert conn.execute('SELECT MAX(version) FROM schema_version').fetchone()[0] == 1
    conn.close()
    assert store.migrate() == 2 and len(list((data / 'backups').iterdir())) == 1  # nothing to do, no new backup


def test_failed_migration_changes_nothing(tmp_path, migrations):
    data = tmp_path / 'data'
    store = TicketStore(data, migrations)
    store.migrate()
    insert_ticket(store)
    write_migration(migrations, '0002_bad.sql', 'ALTER TABLE tickets ADD COLUMN half TEXT;\nTHIS IS NOT SQL;')
    with pytest.raises(sqlite3.Error):
        store.migrate()
    assert store.schema_version() == 1 and store.list()['total'] == 1
    conn = sqlite3.connect(store.path)
    assert 'half' not in [r[1] for r in conn.execute('PRAGMA table_info(tickets)')]
    conn.close()


def test_database_newer_than_the_code_is_refused(tmp_path, migrations):
    data = tmp_path / 'data'
    store = TicketStore(data, migrations)
    store.migrate()
    conn = sqlite3.connect(store.path)
    conn.execute("INSERT INTO schema_version VALUES (99, 'x')")
    conn.commit()
    conn.close()
    with pytest.raises(TicketDbError):
        store.migrate()


def test_unusable_storage_disables_tickets_only(monkeypatch, tmp_path):
    blocker = tmp_path / 'file'
    blocker.write_text('not a folder')
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(blocker / 'nested'))
    with TestClient(main.app) as c:
        r = c.get('/api/tickets', headers=AUTH)
        assert r.status_code == 503 and r.json()['code'] == 'store_unavailable'
        assert c.get('/api/health', headers=AUTH).status_code == 200


# ---- MDR (endpoint / CrowdStrike Falcon) detections, entered by the analyst

MDR_HOST = 'SSLC2'
MDR_SHA = 'a' * 64
MDR_CONSOLE = 'https://falcon.us-2.crowdstrike.com/activity-v2/detections/abcdef'
MDR_DETECTION = 'Defense Evasion via crowdstrike_sample_detection'


def mdr_alert(**over):
    base = dict(detected_at='2026-11-12T15:39:36', host_name=MDR_HOST, vendor_severity='low',
                detection_name=MDR_DETECTION, file_sha256=MDR_SHA, console_url=MDR_CONSOLE, note='승인된 시험 탐지')
    base.update(over)
    return base


def create_mdr(c, alerts=None, **fields):
    body = dict(title='단말 탐지 시험', severity='low', mdr_alerts=alerts or [mdr_alert()])
    body.update(fields)
    r = c.post('/api/tickets/mdr', headers=WRITE, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_existing_network_tickets_carry_source_network(api):
    tid = create(api)
    assert detail(api, tid)['ticket']['source'] == 'network'
    assert api.get('/api/tickets', headers=AUTH).json()['rows'][0]['source'] == 'network'


def test_mdr_ticket_is_created_without_an_event_key_and_never_touches_splunk(api):
    body = create_mdr(api)
    t = body['ticket']
    assert t['source'] == 'mdr' and t['primary_src'] is None and t['primary_dst'] == MDR_HOST
    alert = body['mdr_alerts'][0]
    assert alert['host_name'] == MDR_HOST and alert['entered_by'] == 'analyst' and alert['file_sha256'] == MDR_SHA
    assert not api.splunk.calls  # the MDR path runs no Splunk search at all


def test_network_create_still_requires_an_event_key_and_mdr_is_the_only_keyless_source(api):
    r = api.post('/api/tickets', headers=WRITE, json=dict(title='t', severity='low'))
    assert r.status_code == 422 and not api.splunk.calls
    assert api.post('/api/tickets/mdr', headers=WRITE, json=dict(title='t', mdr_alerts=[mdr_alert()])).status_code == 201


def test_uppercase_sha256_is_stored_lowercase(api):
    alert = create_mdr(api, alerts=[mdr_alert(file_sha256='A' * 64)])['mdr_alerts'][0]
    assert alert['file_sha256'] == 'a' * 64


def test_optional_mdr_fields_may_be_omitted(api):
    alert = create_mdr(api, alerts=[mdr_alert(file_sha256=None, console_url=None, note=None)])['mdr_alerts'][0]
    assert alert['file_sha256'] is None and alert['console_url'] is None and alert['note'] is None


@pytest.mark.parametrize('over,code', [
    (dict(host_name=''), None), (dict(host_name='bad host'), 'invalid_host'), (dict(host_name='x' * 64), None),
    (dict(vendor_severity='sev5'), None),
    (dict(detection_name=''), None), (dict(detection_name='x' * 201), None),
    (dict(file_sha256='zz'), 'invalid_sha256'), (dict(file_sha256='a' * 63), 'invalid_sha256'),
    (dict(console_url='https://evil.test/x'), 'invalid_console_url'),
    (dict(console_url='http://falcon.us-2.crowdstrike.com/x'), 'invalid_console_url'),
    (dict(detected_at='not-a-time'), 'invalid_detected_at'),
    (dict(note='x' * 1001), None),
])
def test_mdr_alert_validation_rejects_bad_fields(api, over, code):
    r = api.post('/api/tickets/mdr', headers=WRITE, json=dict(title='t', severity='low', mdr_alerts=[mdr_alert(**over)]))
    assert r.status_code == 422, r.text
    if code:
        assert r.json().get('code') == code
    assert not api.splunk.calls


def test_mdr_detection_time_far_in_the_future_is_refused_but_small_skew_is_allowed(api):
    future = (datetime.now(KST) + timedelta(seconds=600)).strftime('%Y-%m-%dT%H:%M:%S')
    r = api.post('/api/tickets/mdr', headers=WRITE, json=dict(title='t', severity='low', mdr_alerts=[mdr_alert(detected_at=future)]))
    assert r.status_code == 422 and r.json()['code'] == 'future_detected_at'
    near = (datetime.now(KST) + timedelta(seconds=60)).strftime('%Y-%m-%dT%H:%M:%S')
    assert api.post('/api/tickets/mdr', headers=WRITE, json=dict(title='t', severity='low', mdr_alerts=[mdr_alert(detected_at=near)])).status_code == 201


def test_mdr_ticket_severity_defaults_from_the_vendor_and_informational_is_low(api):
    assert create_mdr(api, severity=None, alerts=[mdr_alert(vendor_severity='high')])['ticket']['severity'] == 'high'
    assert create_mdr(api, severity=None, alerts=[mdr_alert(vendor_severity='informational')])['ticket']['severity'] == 'low'
    assert create_mdr(api, severity='critical', alerts=[mdr_alert(vendor_severity='low')])['ticket']['severity'] == 'critical'


def test_mdr_alerts_can_be_added_to_any_ticket_and_land_in_history(api):
    tid = create(api)  # a network ticket
    r = api.post(f'/api/tickets/{tid}/mdr-alerts', headers=WRITE, json=dict(mdr_alerts=[mdr_alert(detected_at='2026-11-12T15:51:26')]))
    assert r.status_code == 200
    d = detail(api, tid)
    assert len(d['mdr_alerts']) == 1
    attached = [h for h in d['history'] if h['action'] == 'attach_mdr']
    assert len(attached) == 1 and attached[0]['to_value'] == '2026-11-12T15:51:26+09:00'
    assert '단말 탐지' in attached[0]['text'] and MDR_HOST in attached[0]['text'] and MDR_DETECTION in attached[0]['text']


def test_adding_mdr_alerts_touches_no_splunk_and_appends(api):
    tid = create_mdr(api)['ticket']['id']
    assert not api.splunk.calls
    r = api.post(f'/api/tickets/{tid}/mdr-alerts', headers=WRITE, json=dict(mdr_alerts=[mdr_alert(detected_at='2026-11-12T15:51:26')]))
    assert r.status_code == 200 and not api.splunk.calls and len(detail(api, tid)['mdr_alerts']) == 2


def test_mdr_alerts_cannot_be_added_to_a_closed_ticket(api):
    tid = at_status(api, 'closed')
    r = api.post(f'/api/tickets/{tid}/mdr-alerts', headers=WRITE, json=dict(mdr_alerts=[mdr_alert()]))
    assert r.status_code == 409 and r.json()['code'] == 'closed'


def test_mdr_alerts_have_no_edit_or_delete_route(api):
    body = create_mdr(api)
    tid, aid = body['ticket']['id'], body['mdr_alerts'][0]['id']
    assert api.patch(f'/api/tickets/{tid}/mdr-alerts', headers=WRITE, json=dict(mdr_alerts=[mdr_alert()])).status_code == 405
    assert api.delete(f'/api/tickets/{tid}/mdr-alerts/{aid}', headers=WRITE).status_code in (404, 405)


@pytest.mark.parametrize('sql', ["UPDATE ticket_mdr_alerts SET host_name='x'", 'DELETE FROM ticket_mdr_alerts'])
def test_mdr_alerts_are_append_only_even_with_sql(api, sql):
    create_mdr(api)
    conn = sqlite3.connect(api.db)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql)
    conn.close()
    assert detail(api, create_mdr(api)['ticket']['id'])['mdr_alerts']


def test_list_filters_by_source(api):
    net = create(api)
    mdr = create_mdr(api)['ticket']['id']
    get = lambda **p: api.get('/api/tickets', params=p, headers=AUTH).json()
    assert {r['id'] for r in get(source='mdr')['rows']} == {mdr}
    assert {r['id'] for r in get(source='network')['rows']} == {net}
    assert get()['total'] == 2
    assert api.get('/api/tickets', params=dict(source='x'), headers=AUTH).status_code == 422


def test_report_has_an_mdr_section_marked_unverified_with_analyst_time(api):
    tid = create_mdr(api)['ticket']['id']
    text = report(api, tid).text
    assert '## 단말 탐지(MDR)' in text and '시스템 검증 안 됨' in text and '담당자 입력' in text
    assert MDR_HOST in text and 'crowdstrike_sample_detection' in text and MDR_SHA in text and MDR_CONSOLE in text
    assert re.search(r'최초 탐지 시각: 2026-11-12 15:39:36 \(KST\) \(담당자 입력\)', text)


def test_report_of_a_network_ticket_has_no_mdr_section(api):
    text = report(api, create(api)).text
    assert '단말 탐지(MDR)' not in text and '시스템 검증 안 됨' not in text
    positions = [text.index(s) for s in ('## 2. 근거 이벤트', '## 3. 판정·공격 결과')]
    assert positions == sorted(positions)


def test_pdf_report_includes_the_mdr_section(api):
    tid = create_mdr(api)['ticket']['id']
    pdf = pdf_report(api, tid)
    assert compact('단말 탐지(MDR)') in pdf and compact('시스템 검증 안 됨') in pdf and MDR_HOST in pdf and MDR_SHA in pdf
