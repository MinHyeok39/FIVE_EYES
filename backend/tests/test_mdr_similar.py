"""D8 (2026-11-19): MDR duplicate tickets. A detection already on a ticket shows that ticket, and before [티켓 생성] the
screen asks for tickets made from another detection of the same host and detection name (rules.yaml tickets.mdr_similar_days).
Synthetic values only; the fake Splunk and the client come from test_mdr_detections."""
import time

import pytest
import yaml

from app import main, settings_rules
from app.settings_rules import ConfigError, load_rules
from test_mdr_detections import AUTH, WRITE, FakeMdrSplunk, api, create_ticket, mdr_row  # noqa: F401 (api is a fixture)

DAY = 86400
T0 = int(time.time()) - 3 * DAY
KEYS = [c * 64 for c in 'abcdef'] + ['0' * 64]


def similar(c, key):
    r = c.get(f'/api/mdr/detections/{key}/similar-tickets', headers=AUTH)
    assert r.status_code == 200, r.text
    return r.json()


def ticket_for(c, key, **row):
    c.splunk.mdr[key] = mdr_row(key, **row)
    r = create_ticket(c, [key])
    assert r.status_code == 201, r.text
    return r.json()['ticket']['id']


def test_same_host_and_name_within_the_window_is_a_candidate(api):
    first = ticket_for(api, KEYS[0], epoch=T0 - 2 * DAY)
    api.splunk.mdr[KEYS[1]] = mdr_row(KEYS[1], epoch=T0)
    body = similar(api, KEYS[1])
    assert body['days'] == 7 and body['linked'] == []
    assert [(t['id'], t['status'], t['detections']) for t in body['candidates']] == [(first, 'new', 1)]
    # Only a warning: creating anyway still works.
    assert create_ticket(api, [KEYS[1]]).status_code == 201


def test_other_host_or_other_name_is_not_a_candidate_but_case_is_ignored(api):
    ticket_for(api, KEYS[0], host='OTHERHOST', epoch=T0)
    ticket_for(api, KEYS[1], detection='Another detection', epoch=T0)
    same = ticket_for(api, KEYS[2], host='testhost1', epoch=T0)        # Windows host names ignore case
    api.splunk.mdr[KEYS[3]] = mdr_row(KEYS[3], epoch=T0 + 60)
    assert [t['id'] for t in similar(api, KEYS[3])['candidates']] == [same]


def test_seven_day_boundary_counts_from_this_detection_time(api):
    inside = ticket_for(api, KEYS[0], epoch=T0 - 7 * DAY)              # exactly 7 days before: in
    ticket_for(api, KEYS[1], epoch=T0 - 7 * DAY - 1)                    # one second more: out
    later = ticket_for(api, KEYS[2], epoch=T0 + DAY)                    # a later detection of the same kind: in
    api.splunk.mdr[KEYS[3]] = mdr_row(KEYS[3], epoch=T0)
    assert [t['id'] for t in similar(api, KEYS[3])['candidates']] == [later, inside]


def test_manual_mdr_ticket_is_not_compared(api):
    manual = dict(detected_at='2026-11-18T13:00:00', host_name='TESTHOST1', vendor_severity='high',
                  detection_name='Defense Evasion via Falcon synthetic detection')
    r = api.post('/api/tickets/mdr', headers=WRITE, json=dict(title='수기 입력', mdr_alerts=[manual]))
    assert r.status_code == 201, r.text
    api.splunk.mdr[KEYS[0]] = mdr_row(KEYS[0], epoch=T0)
    assert similar(api, KEYS[0])['candidates'] == []


def test_any_status_counts_and_the_status_is_given(api):
    tid = ticket_for(api, KEYS[0], epoch=T0)
    store = main.app.state.tickets
    store.patch(tid, dict(assignee='가상담당'), 'analyst')
    store.set_status(tid, 'investigating', None, 'analyst')
    store.patch(tid, dict(verdict='false_positive'), 'analyst')
    store.comment(tid, '오탐', 'analyst')
    store.close(tid, '오탐', 'analyst')
    api.splunk.mdr[KEYS[1]] = mdr_row(KEYS[1], epoch=T0 + 60)
    assert [(t['id'], t['status']) for t in similar(api, KEYS[1])['candidates']] == [(tid, 'closed')]


def test_one_ticket_with_two_matching_detections_is_listed_once(api):
    tid = ticket_for(api, KEYS[0], epoch=T0)
    api.splunk.mdr[KEYS[1]] = mdr_row(KEYS[1], epoch=T0 + 60)
    assert api.post(f'/api/tickets/{tid}/mdr-detections', headers=WRITE, json=dict(detection_keys=[KEYS[1]])).status_code == 200
    api.splunk.mdr[KEYS[2]] = mdr_row(KEYS[2], epoch=T0 + 120)
    [only] = similar(api, KEYS[2])['candidates']
    assert only['id'] == tid and only['detections'] == 2


def test_linked_tickets_on_the_list_and_the_detail(api):
    tid = ticket_for(api, KEYS[0], epoch=T0)
    api.splunk.mdr[KEYS[1]] = mdr_row(KEYS[1], host='OTHERHOST', epoch=T0)
    rows = {r['detection_key']: r for r in api.get('/api/mdr/detections?range=14d', headers=AUTH).json()['rows']}
    assert [t['id'] for t in rows[KEYS[0]]['tickets']] == [tid] and rows[KEYS[0]]['tickets'][0]['status'] == 'new'
    assert rows[KEYS[1]]['tickets'] == []
    detail = api.get(f'/api/mdr/detections/{KEYS[0]}', headers=AUTH).json()['detection']
    assert [t['id'] for t in detail['tickets']] == [tid]
    # The detection already on a ticket: the check says where, and the server still refuses a second ticket.
    assert [t['id'] for t in similar(api, KEYS[0])['linked']] == [tid]
    r = create_ticket(api, [KEYS[0]])
    assert r.status_code == 409 and r.json()['code'] == 'on_other_ticket' and r.json()['ticket_id'] == tid


def test_check_then_create_searches_splunk_once(api):
    api.splunk.mdr[KEYS[0]] = mdr_row(KEYS[0], epoch=T0)
    similar(api, KEYS[0])
    assert create_ticket(api, [KEYS[0]]).status_code == 201
    assert len(api.splunk.calls) == 1        # the create reads the same cached verification


def test_check_refuses_a_bad_or_missing_detection(api):
    assert api.get('/api/mdr/detections/zzz/similar-tickets', headers=AUTH).status_code == 422
    r = api.get(f'/api/mdr/detections/{KEYS[0]}/similar-tickets', headers=AUTH)
    assert r.status_code == 409 and r.json()['code'] == 'mdr_not_found'


def write_rules(tmp_path, change):
    data = yaml.safe_load((settings_rules.CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    change(data['tickets'])
    (tmp_path / 'attackers.yaml').write_text((settings_rules.CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


@pytest.mark.parametrize('value', [0, 31, '7', True, None])
def test_the_window_is_a_checked_setting(tmp_path, value):
    with pytest.raises(ConfigError):
        load_rules(write_rules(tmp_path, lambda t: t.update(mdr_similar_days=value)))
    assert load_rules(write_rules(tmp_path, lambda t: t.update(mdr_similar_days=14))).tickets.mdr_similar_days == 14
