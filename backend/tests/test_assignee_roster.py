"""D5 (2026-11-19): analysis starts with an assignee from the roster. The roster is SOC_DATA_DIR/assignees.yaml, outside Git.
Store-level tests on a temporary database plus the API on the shared test client. Names here are made up."""
import base64
import os
import time

import pytest
from fastapi.testclient import TestClient

from app import main
from app.tickets import ASSIGNEE_ROSTER_FILE, TicketError, TicketStore, parse_assignee_roster

ACTOR = 'analyst'
ROSTER = ['가상분석가', '가상담당']


@pytest.fixture
def store(tmp_path):
    s = TicketStore(tmp_path)
    s.migrate()
    return s


def write_roster(folder, names=ROSTER, text=None):
    path = folder / ASSIGNEE_ROSTER_FILE
    path.write_text(text if text is not None else 'assignees:\n' + ''.join(f'  - {n}\n' for n in names), encoding='utf-8')
    return path


def new_ticket(store, assignee=''):
    return store.create(dict(title='담당 시험', severity='high', assignee=assignee), [], ACTOR)['ticket']['id']


def refused(code, call, *args, status=409, **kwargs):
    with pytest.raises(TicketError) as caught:
        call(*args, **kwargs)
    assert caught.value.status == status and caught.value.code == code, (caught.value.code, caught.value.detail)
    return caught.value


def closed_without_assignee(store, start_as=ROSTER[0]):
    """A closed ticket whose assignee is empty, like the two MDR tickets closed before D5: started, assignee cleared, closed."""
    tid = new_ticket(store, start_as)
    store.set_status(tid, 'investigating', None, ACTOR)
    store.patch(tid, dict(assignee='', verdict='benign'), ACTOR)
    store.comment(tid, '정상 행위 확인', ACTOR)
    store.close(tid, '정상 행위', ACTOR)
    assert store.get(tid)['ticket']['assignee'] == '' and store.get(tid)['ticket']['status'] == 'closed'
    return tid


def test_start_takes_only_a_roster_name(store, tmp_path):
    write_roster(tmp_path)
    empty = refused('assignee_required', store.set_status, new_ticket(store), 'investigating', None, ACTOR)
    assert '명단에서 고르고 저장한 뒤' in empty.detail
    refused('assignee_required', store.set_status, new_ticket(store, '   '), 'investigating', None, ACTOR)
    outside = refused('assignee_required', store.set_status, new_ticket(store, '명단밖사람'), 'investigating', None, ACTOR)
    assert "'명단밖사람'" in outside.detail and '명단에 없습니다' in outside.detail
    tid = new_ticket(store, ROSTER[1])
    assert store.set_status(tid, 'investigating', None, ACTOR)['ticket']['status'] == 'investigating'


def test_refused_start_changes_nothing(store, tmp_path):
    write_roster(tmp_path)
    tid = new_ticket(store, '명단밖사람')
    before = store.get(tid)
    refused('assignee_required', store.set_status, tid, 'investigating', None, ACTOR)
    after = store.get(tid)
    assert after['ticket'] == before['ticket'] and after['history'] == before['history']


def test_without_a_roster_only_an_empty_assignee_is_refused(store):
    assert store.assignee_roster() == dict(configured=False, names=[], error=None)
    refused('assignee_required', store.set_status, new_ticket(store), 'investigating', None, ACTOR)
    assert store.set_status(new_ticket(store, '누구든'), 'investigating', None, ACTOR)['ticket']['status'] == 'investigating'


def test_other_transitions_keep_their_own_refusal(store, tmp_path):
    write_roster(tmp_path)
    tid = new_ticket(store)               # no assignee, but the wrong target is said first, as before
    refused('invalid_transition', store.set_status, tid, 'closed', None, ACTOR)


def test_reopen_without_assignee_needs_a_roster_name(store, tmp_path):
    tid = closed_without_assignee(store)
    write_roster(tmp_path)
    refused('assignee_required', store.reopen, tid, '추가 증거', ACTOR)
    refused('assignee_required', store.reopen, tid, '추가 증거', ACTOR, assignee='명단밖사람')
    refused('missing_reason', store.reopen, tid, '', ACTOR, assignee=ROSTER[0])   # the reason is still asked first
    record = store.reopen(tid, '추가 증거', ACTOR, assignee=ROSTER[1])
    assert record['ticket']['status'] == 'investigating' and record['ticket']['assignee'] == ROSTER[1]
    last = [(h['action'], h['from_value'], h['to_value'], h['note']) for h in record['history']][-2:]
    assert last == [('reopen', 'closed', 'investigating', '추가 증거'), ('field', '', ROSTER[1], 'assignee')]


def test_reopen_keeps_an_existing_assignee_even_off_the_roster(store, tmp_path):
    tid = new_ticket(store, '예전담당')    # set before the roster existed
    store.set_status(tid, 'investigating', None, ACTOR)
    store.patch(tid, dict(verdict='benign'), ACTOR)
    store.comment(tid, '정상', ACTOR)
    store.close(tid, '정상', ACTOR)
    write_roster(tmp_path)
    refused('assignee_kept', store.reopen, tid, '재검토', ACTOR, assignee=ROSTER[0])
    record = store.reopen(tid, '재검토', ACTOR)
    assert record['ticket']['assignee'] == '예전담당' and record['history'][-1]['action'] == 'reopen'


def test_a_broken_roster_stops_the_start_and_says_so(store, tmp_path):
    write_roster(tmp_path, text='assignees: 가상분석가\n')
    state = store.assignee_roster()
    assert state['configured'] and not state['names'] and ASSIGNEE_ROSTER_FILE in state['error']
    refused('assignee_roster_invalid', store.set_status, new_ticket(store, '가상분석가'), 'investigating', None, ACTOR, status=503)


def test_a_roster_edit_applies_without_restart(store, tmp_path):
    path = write_roster(tmp_path, ['가상분석가'])
    tid = new_ticket(store, '가상담당')
    refused('assignee_required', store.set_status, tid, 'investigating', None, ACTOR)
    write_roster(tmp_path, ['가상분석가', '가상담당'])
    stamp = time.time() + 5
    os.utime(path, (stamp, stamp))       # a later mtime, whatever the file system's time resolution
    assert store.set_status(tid, 'investigating', None, ACTOR)['ticket']['status'] == 'investigating'


@pytest.mark.parametrize('text, reason', [
    ('', '목록'), ('- 가상분석가\n', '목록'), ('assignees: []\n', '1개 이상'), ('assignees: [가상분석가, 가상분석가]\n', '두 번'),
    ('assignees: [123]\n', '글자'), ('assignees: ["  "]\n', '글자'), ('assignees: [' + 'ㄱ' * 65 + ']\n', '글자'),
])
def test_roster_file_form(text, reason):
    with pytest.raises(ValueError) as caught:
        parse_assignee_roster(text)
    assert reason in str(caught.value)


def test_roster_names_are_trimmed_and_keep_their_order():
    assert parse_assignee_roster('# 명단\nassignees:\n  - " 가상담당 "\n  - 가상분석가\n') == ['가상담당', '가상분석가']


# ---- API: the roster the screen offers, and the same refusals over HTTP
PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
WRITE = {**AUTH, 'X-FE-Request': '1'}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        c.data_dir = tmp_path
        yield c


def test_api_roster_and_start(client):
    assert client.get('/api/tickets/assignees', headers=AUTH).json() == dict(configured=False, assignees=[], error=None)
    write_roster(client.data_dir)
    assert client.get('/api/tickets/assignees', headers=AUTH).json() == dict(configured=True, assignees=ROSTER, error=None)
    store = main.app.state.tickets
    tid = new_ticket(store, '명단밖사람')
    r = client.post(f'/api/tickets/{tid}/status', headers=WRITE, json=dict(status='investigating'))
    assert r.status_code == 409 and r.json()['code'] == 'assignee_required'
    assert client.patch(f'/api/tickets/{tid}', headers=WRITE, json=dict(assignee=ROSTER[0])).status_code == 200
    assert client.post(f'/api/tickets/{tid}/status', headers=WRITE, json=dict(status='investigating')).json()['ticket']['status'] == 'investigating'


def test_api_reopen_carries_the_assignee(client):
    store = main.app.state.tickets
    tid = closed_without_assignee(store, start_as='누구든')
    write_roster(client.data_dir)
    r = client.post(f'/api/tickets/{tid}/reopen', headers=WRITE, json=dict(reason='재검토'))
    assert r.status_code == 409 and r.json()['code'] == 'assignee_required'
    r = client.post(f'/api/tickets/{tid}/reopen', headers=WRITE, json=dict(reason='재검토', assignee=ROSTER[0]))
    assert r.status_code == 200 and r.json()['ticket']['assignee'] == ROSTER[0]
    assert client.post(f'/api/tickets/{tid}/reopen', headers=WRITE, json=dict(reason='x', extra=1)).status_code == 422
