"""AI 후보 목록(E4, 실시간 연동 2단계 C7). 시험 기준 K4·X8·X9, F8(꺼져 있어도 저장된 후보는 읽힘).

판정만 보고 목록을 정하므로 따로 저장하지 않는다. 가짜 Splunk와 티켓 도우미는 test_ml_tickets.py 것을 쓴다.
"""
import csv
import io
import sqlite3

from app import main, ml_routes
from app.tickets import AI_CANDIDATE_MAX
from test_ml_tickets import AUTH, WRITE, ai_body, api, create_ai, enable, key_of, record, start  # noqa: F401  (api는 fixture)


def verdict(c, tid, value):
    r = c.patch(f'/api/tickets/{tid}', headers=WRITE, json=dict(verdict=value))
    assert r.status_code == 200, r.text


def listed(c, kind):
    r = c.get('/api/ml/candidates', params=dict(kind=kind), headers=AUTH)
    assert r.status_code == 200, r.text
    return r.json()


def csv_rows(c, kind):
    r = c.get('/api/ml/candidates', params=dict(kind=kind, format='csv'), headers=AUTH)
    assert r.status_code == 200 and r.headers['content-type'].startswith('text/csv')
    assert r.text.startswith('﻿') and 'attachment' in r.headers['content-disposition']
    return list(csv.reader(io.StringIO(r.text.lstrip('﻿')))), r


def test_K4_a_verdict_moves_the_ticket_between_lists_at_once(api):
    tid = create_ai(api)['ticket']['id']
    assert listed(api, 'rule')['rows'] == [] and listed(api, 'normal')['rows'] == []  # 판정 전(확인 중)은 어느 쪽도 아님
    start(api, tid)
    verdict(api, tid, 'true_positive')
    (row,) = listed(api, 'rule')['rows']
    assert row['ticket_id'] == tid and row['verdict_label'] == '정탐' and row['label'] == 'suspect_unpaired' and row['risk'] == 54
    assert row['status_label'] == '분석 중' and row['model_short'] == 'abababab' and isinstance(row['event_time_epoch'], int)
    assert listed(api, 'normal')['rows'] == []
    for value in ('false_positive', 'benign'):
        verdict(api, tid, value)
        assert listed(api, 'rule')['rows'] == [] and [r['ticket_id'] for r in listed(api, 'normal')['rows']] == [tid]
    verdict(api, tid, 'pending')
    assert listed(api, 'rule')['rows'] == [] and listed(api, 'normal')['rows'] == []


def test_network_tickets_never_become_candidates(api):
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.ids[0])], title='IDS', severity='high', assignee='담당'))
    tid = r.json()['ticket']['id']
    start(api, tid)
    verdict(api, tid, 'true_positive')
    assert listed(api, 'rule')['rows'] == []


def test_X8_X9_csv_has_no_raw_log_no_secret_and_no_live_formula(api):
    web = api.splunk.web[0]
    api.splunk.records[key_of(web)] = record(web, path='=HYPERLINK("http://x")', evidence=['@SUM(1)', '+cmd', '-2', 'kw:dropped'])  # 근거는 3개까지
    tid = create_ai(api)['ticket']['id']
    start(api, tid)
    verdict(api, tid, 'true_positive')
    rows, response = csv_rows(api, 'rule')
    assert tuple(rows[0]) == ml_routes.CANDIDATE_COLUMNS and len(rows) == 2 and response.headers['x-fe-has-more'] == 'false'
    assert not any('raw' in name for name in rows[0]) and '담당' not in rows[0] and 'title' not in rows[0]
    line = dict(zip(rows[0], rows[1]))
    assert line['path'] == '\'=HYPERLINK("http://x")' and line['evidence'] == "'@SUM(1) · +cmd · -2"
    assert line['query'] == 'q=1&password=***' and line['risk'] == '54' and line['label'] == 'suspect_unpaired'
    text = response.text
    assert 'hunter2' not in text and web['_raw'] not in text and 'curl/8' not in text
    assert 'hunter2' not in str(listed(api, 'rule'))


def test_csv_cell_rule():
    assert [ml_routes.csv_cell(v) for v in ('=1', '+1', '-1', '@a', '\tx', '\rx', 'a=1', None, 7)] == \
        ["'=1", "'+1", "'-1", "'@a", "'\tx", "'\rx", 'a=1', '', '7']


def test_has_more_after_the_limit(api, monkeypatch):
    tid = create_ai(api)['ticket']['id']
    start(api, tid)
    verdict(api, tid, 'true_positive')
    for n in (1, 2):
        main.result_cache.clear()
        r = api.post(f'/api/tickets/{tid}/events', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.web[n])]))
        assert r.status_code == 200
    store = main.app.state.tickets
    assert len(store.ai_candidates('rule')['rows']) == 3 and store.ai_candidates('rule')['has_more'] is False
    part = store.ai_candidates('rule', limit=2)
    assert len(part['rows']) == 2 and part['has_more'] is True
    assert AI_CANDIDATE_MAX == 1000 and listed(api, 'rule')['limit'] == 1000


def test_F8_candidates_stay_readable_when_off_and_read_no_splunk(api, monkeypatch):
    tid = create_ai(api)['ticket']['id']
    start(api, tid)
    verdict(api, tid, 'benign')
    enable(monkeypatch, enabled=False)
    calls = len(api.splunk.calls)
    assert [r['ticket_id'] for r in listed(api, 'normal')['rows']] == [tid]
    csv_rows(api, 'normal')
    assert len(api.splunk.calls) == calls


def test_bad_kind_and_login(api):
    assert api.get('/api/ml/candidates', params=dict(kind='all'), headers=AUTH).status_code == 422
    assert api.get('/api/ml/candidates', params=dict(kind='rule')).status_code == 401
    assert api.get('/api/ml/candidates', params=dict(kind='rule', format='xlsx'), headers=AUTH).status_code == 422


def test_scores_of_one_ticket_keep_their_order(api):
    tid = create_ai(api)['ticket']['id']
    main.result_cache.clear()
    api.post(f'/api/tickets/{tid}/events', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.web[1])]))
    start(api, tid)
    verdict(api, tid, 'true_positive')
    conn = sqlite3.connect(api.db)
    order = [r[0] for r in conn.execute('SELECT event_key FROM ticket_ai_scores ORDER BY id')]
    conn.close()
    assert [r['event_key'] for r in listed(api, 'rule')['rows']] == order
