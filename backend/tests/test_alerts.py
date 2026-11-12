"""P7-1 stage 4: the real-time alert poller and store. No Splunk: a fake search answers with stats rows."""
import asyncio
import base64
import logging

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main
from app.alerts import (CATCH_UP_SECONDS, DELAY_NOTE, IDLE_SECONDS, INDEX_LAG_SECONDS, KEEP, LATE_SECONDS, REQUEST_CHARS, AlertPoller,
                        AlertStore, clock_text)
from app.queries import ALERT_ROW_LIMIT, EXTRACT, FW_FIELDS, NORMALIZE, alert_query

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
NOW = 1794450000  # 2026-11-12 11:20 KST


def row(sid='1000101', src='10.10.10.101', minute=NOW - 120, count=3, **extra):
    base = dict(sid_label=sid, n_src=src, minute=str(minute), count=str(count), first_seen=str(minute + 1), last_seen=str(minute + 50),
                sample_raw=f'suricata[1]: [1:{sid}:1] CUSTOM WEB SQLi [Priority: 1] {{TCP}} {src}:40000 -> 192.168.20.10:80',
                sample_time=str(minute + 50), src_port='40000', src_ports='1', dest_ip='192.168.20.10', dest_port='80',
                drop_n='0', wdrop_n=str(count), alert_n='0', gid='1', sid=sid, signature='CUSTOM WEB SQLi', priority='1',
                severity='Critical', threat_type='SQL Injection', fp='0', attacker_id='artex')
    base.update(extra)
    return base


class FakeSearch:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    async def __call__(self, spl, earliest, latest):
        self.calls.append((spl, earliest, latest))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


def poll(poller):
    asyncio.run(poller.poll_once())


# The query ------------------------------------------------------------------------------------------------------------

def test_query_reads_suricata_priority_1_and_2_by_index_time_with_the_common_rules():
    q = alert_query(1794449400, 1794449990)
    assert q.startswith('search index=fiveeyes_ids sourcetype="suricata:syslog" ("Priority: 1" OR "Priority: 2") _index_earliest=1794449400 _index_latest=1794449990')
    assert EXTRACT + FW_FIELDS + NORMALIZE in q, 'the same parsing and labels as every dashboard number'
    assert '| where engine="suricata" AND (priority="1" OR priority="2") AND isnull(ids_scope) AND isnull(system_rule)' in q
    assert 'snort' not in q.split('NORMALIZE')[0].split(EXTRACT)[0], 'Snort is not an alert source'
    assert ' by sid_label n_src minute | sort 0 -minute | head 501' in q and ALERT_ROW_LIMIT == 500
    assert alert_query(1.9, 2.9).split('_index_latest=')[1].startswith('2 '), 'index times are whole seconds'


# The store ------------------------------------------------------------------------------------------------------------

def test_one_alert_per_sid_source_and_minute_and_later_events_add_to_it():
    store = AlertStore()
    assert store.upsert(row(count=3), 1, True) == 'new'
    assert store.upsert(row(sid='1000102', count=1), 1, True) == 'new'
    assert store.upsert(row(src='10.10.10.100', count=1, attacker_id='kali'), 1, True) == 'new'
    assert store.upsert(row(minute=NOW - 60, count=1), 1, True) == 'new', 'the next minute is another alert'
    # A late event of the first group, found by a later poll: x N grows and the alert gets a new seq.
    first = store.since(0)[0]
    assert store.upsert(row(count=2, wdrop_n='1', drop_n='1', first_seen=str(NOW - 120), sample_time=str(NOW - 61)), 2, True) == 'updated'
    alerts = {a['id']: a for a in store.since(0)}
    again = alerts[first['id']]
    assert len(alerts) == 4 and again['count'] == 5 and again['seq'] > first['seq'] and again['created_seq'] == first['created_seq']
    assert again['first_seen'] == NOW - 120 and again['round'] == 2
    assert again['actions'] == [dict(id='Drop', label='Drop 판정', count=1), dict(id='wDrop', label='차단 룰(미차단)', count=4)]
    assert [a['id'] for a in store.since(first['seq'])][-1] == first['id'], 'only what changed after since'


def test_only_the_last_200_alerts_are_kept():
    store = AlertStore()
    for i in range(KEEP + 25):
        store.upsert(row(sid=str(1000000 + i)), 1, True)
    kept = store.since(0)
    assert KEEP == 200 and len(kept) == 200
    assert kept[0]['sid_label'] == str(1000025) and kept[-1]['sid_label'] == str(1000224), 'the oldest updates leave first'


def test_display_fields_labels_and_the_request_text():
    store = AlertStore()
    attack = '<script>alert(1)</script>' + 'x' * 400
    store.upsert(row(src='192.168.20.1', attacker_id='nat_unknown', fp='1', sample_raw=attack, src_ports='3'), 1, True)
    store.upsert(row(src='10.10.10.100', attacker_id='kali', dest_ip='10.10.10.128'), 1, True)
    nat, kali = store.since(0)
    assert nat['src_label'] == '출발지 불명(NAT)' and nat['fp'] is True and nat['many_ports'] is True
    assert nat['request'] == attack[:REQUEST_CHARS] and nat['request_cut'] is True
    assert nat['request'].startswith('<script>'), 'kept as text here; the screen shows it as text only'
    assert kali['src_label'] == 'Kali' and kali['dest_label'] == 'pfSense WAN(NAT 이전)' and nat['dest_label'] == 'Victim'
    assert nat['engine_label'] == 'Suricata 내부 IPS' and nat['severity'] == 'Critical' and nat['threat_type'] == 'SQL Injection'
    assert 'sample_raw' not in nat and 'ports' not in nat


# The poller -----------------------------------------------------------------------------------------------------------

def test_first_poll_reads_the_last_10_minutes_to_the_list_only_then_moves_the_checkpoint():
    search, clock = FakeSearch([[row()], [row(minute=NOW - 60)]]), Clock()
    poller = AlertPoller(search, clock=clock)
    poll(poller)
    spl, earliest, latest = search.calls[0]
    start = NOW - CATCH_UP_SECONDS
    assert f'_index_earliest={start} _index_latest={NOW - INDEX_LAG_SECONDS}' in spl
    assert (earliest, latest) == (start - LATE_SECONDS, NOW + 60)
    assert poller.cp == NOW - INDEX_LAG_SECONDS and poller.state == 'ok'
    assert [a['toast'] for a in poller.store.since(0)] == [False], 'start-up backlog: list only'
    clock.now += 30
    poll(poller)
    assert f'_index_earliest={NOW - INDEX_LAG_SECONDS} _index_latest={NOW + 30 - INDEX_LAG_SECONDS}' in search.calls[1][0]
    assert search.calls[1][1] == NOW - INDEX_LAG_SECONDS - LATE_SECONDS
    assert poller.store.since(0)[-1]['toast'] is True


def test_rows_outside_priority_1_and_2_are_dropped_even_if_returned():
    poller = AlertPoller(FakeSearch([[row(), row(sid='9', priority='3'), row(sid='8', priority=None), row(sid='-')]]), clock=Clock())
    poll(poller)
    assert [a['sid_label'] for a in poller.store.since(0)] == ['1000101']


def test_a_failed_search_keeps_the_checkpoint_and_shows_the_failure():
    clock = Clock()
    search = FakeSearch([[row()], HTTPException(502, 'Splunk TLS/network/response failure; verify route, CA and 8089'), [row(minute=NOW)]])
    poller = AlertPoller(search, clock=clock)
    poll(poller)
    cp = poller.cp
    clock.now += 30
    poll(poller)
    assert poller.cp == cp and poller.state == 'failed'
    snap = poller.snapshot()
    assert snap['status']['text'] == '경보 조회 실패 (Splunk TLS/network/response failure; verify route, CA and 8089)'
    assert snap['status']['last_error_at'] == NOW + 30
    clock.now += 30
    poll(poller)
    assert f'_index_earliest={cp} ' in search.calls[2][0], 'the failed stretch is read again'
    assert poller.state == 'ok' and poller.snapshot()['status'].get('text') is None


def test_failing_for_over_10_minutes_skips_ahead_and_says_so():
    clock = Clock()
    poller = AlertPoller(FakeSearch([[]] + [HTTPException(504, 'timeout')] * 25 + [[]]), clock=clock)
    poll(poller)
    for _ in range(25):
        clock.now += 30
        poll(poller)
    clock.now += 30
    old = poller.cp
    poll(poller)
    gap = poller.store.gaps[-1]
    assert gap['kind'] == 'failed' and gap['start'] == old and gap['end'] == clock.now - CATCH_UP_SECONDS
    assert gap['text'] == f'경보 조회 실패 {clock_text(old)}~{clock_text(clock.now - CATCH_UP_SECONDS)}'


def test_nobody_asking_means_no_search_and_coming_back_reads_10_minutes_with_a_pause_line():
    clock = Clock()
    search = FakeSearch([[row()], [row(minute=NOW + 3000)]])
    poller = AlertPoller(search, clock=clock)

    async def scenario():
        task = asyncio.create_task(poller.run())
        await asyncio.sleep(0)
        assert search.calls == [], 'no request yet: no search'
        poller.touch()
        await asyncio.sleep(0.01)
        assert len(search.calls) == 1, 'the first request wakes the poller at once'
        clock.now += IDLE_SECONDS + 1
        assert not poller.active()
        clock.now += 3000
        poller.touch()
        await asyncio.sleep(0.01)
        task.cancel()
    asyncio.run(scenario())
    assert len(search.calls) == 2
    gap = poller.store.gaps[-1]
    assert gap['kind'] == 'idle' and gap['text'].startswith('경보 조회 쉼 ') and gap['end'] == clock.now - CATCH_UP_SECONDS
    assert f'_index_earliest={clock.now - CATCH_UP_SECONDS} ' in search.calls[1][0]
    assert poller.store.since(0)[-1]['toast'] is False, 'the catch-up after a pause goes to the list only'


def test_501_rows_mean_the_oldest_were_cut():
    rows = [row(sid=str(2000000 + i), minute=NOW - 60 * (i % 9)) for i in range(ALERT_ROW_LIMIT + 1)]
    poller = AlertPoller(FakeSearch([rows]), clock=Clock())
    poll(poller)
    assert poller.truncated and poller.snapshot()['status']['text'] == '경보 과다, 앞부분 생략'
    assert len(poller.store.since(0)) == KEEP


def test_each_poll_is_logged_with_its_search_time(caplog):
    caplog.set_level(logging.INFO, logger='five_eyes.alerts')
    clock = Clock()
    poller = AlertPoller(FakeSearch([[row(), row(sid='1000102')], HTTPException(504, 'timeout')]), clock=clock)
    poll(poller)
    poll(poller)
    assert poller.polls == 1, 'nothing new to read in the same second: no search'
    clock.now += 30
    poll(poller)
    lines = [r.getMessage() for r in caplog.records]
    assert lines[0].startswith('alerts poll 1 ok: ') and 'rows 2, new 2, updated 0' in lines[0]
    assert lines[1].startswith('alerts poll 2 failed: ') and lines[1].endswith('timeout')
    assert poller.polls == 2 and poller.search_seconds >= 0


# The routes -----------------------------------------------------------------------------------------------------------

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        yield c


def test_routes_need_the_login_and_demo_mode_has_no_alerts(client):
    assert client.get('/api/alerts').status_code == 401
    assert client.get('/api/alerts/0123456789abcdef/event').status_code == 401
    body = client.get('/api/alerts', headers=AUTH).json()
    assert body['mode'] == 'DEMO' and body['alerts'] == [] and body['status']['text'] == 'DEMO 모드: 경보 없음'


def test_alerts_route_reads_memory_only_and_keeps_the_poller_awake(client, monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', False)
    search = FakeSearch([])
    poller = AlertPoller(search)
    poller.store.upsert(row(), 1, True)
    main.app.state.alerts = poller
    try:
        body = client.get('/api/alerts?since=0', headers=AUTH).json()
        assert body['mode'] == 'LIVE' and len(body['alerts']) == 1 and body['status']['delay_note'] == DELAY_NOTE
        assert poller.active() and search.calls == [], 'the route itself never searches'
        assert client.get(f'/api/alerts?since={body["seq"]}', headers=AUTH).json()['alerts'] == []
        assert client.get('/api/alerts?since=-1', headers=AUTH).status_code == 422
        assert client.get('/api/alerts/not-an-id/event', headers=AUTH).status_code == 404
        assert client.get('/api/alerts/0123456789abcdef/event', headers=AUTH).status_code == 404
    finally:
        main.app.state.alerts = None


def test_alert_event_reads_the_representative_event_back(client, monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', False)
    poller = AlertPoller(FakeSearch([]))
    poller.store.upsert(row(), 1, True)
    alert = poller.store.since(0)[0]
    raw = poller.store.get(alert['id'])['sample_raw']
    seen = []

    async def fake_verified(keys):
        seen.append(keys)
        return [(keys[0], dict(index='fiveeyes_ids', _raw=raw, _time=str(NOW - 70), sid='1000101'))]
    monkeypatch.setattr(main, 'verified_events', fake_verified)
    main.app.state.alerts = poller
    try:
        body = client.get(f'/api/alerts/{alert["id"]}/event', headers=AUTH).json()
        assert body['row']['_raw'] == raw and body['row']['event_key'] == seen[0][0] and seen[0][0].startswith(f'v1.fiveeyes_ids.{NOW - 70}.')
    finally:
        main.app.state.alerts = None


def test_screen_wording_of_the_delay():
    assert DELAY_NOTE == '30초마다 확인 · 최대 약 1분 지연'
