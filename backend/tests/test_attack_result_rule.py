"""판정과 공격 결과를 함께 저장할 때의 규칙: 오탐·정상 행위는 '해당 없음'만, 그 밖의 판정은 '해당 없음'을 받지 않는다.
임시 DB의 TicketStore만 쓴다(Splunk·웹 없음). 저장 형식(표·열)은 바뀌지 않는다."""
import sqlite3

import pytest

from app import daily_report, ml_routes, ticket_labels, ticket_report
from app.ticket_routes import TicketPatch
from app.tickets import ATTACK_RESULTS, TicketError, TicketStore

ACTOR = 'analyst'
NO_ATTACK = ('false_positive', 'benign')
FOUR = ('unknown', 'blocked', 'attempted', 'succeeded')


@pytest.fixture
def store(tmp_path):
    s = TicketStore(tmp_path)
    s.migrate()
    return s


def started(store):
    tid = store.create(dict(title='공격 결과 규칙 시험', severity='high', assignee='시험담당'), [], ACTOR)['ticket']['id']
    store.set_status(tid, 'investigating', None, ACTOR)
    return tid


def pair(store, tid):
    ticket = store.get(tid)['ticket']
    return ticket['verdict'], ticket['attack_success']


def refused(code, store, tid, **changes):
    before = store.get(tid)
    with pytest.raises(TicketError) as caught:
        store.patch(tid, changes, ACTOR)
    assert caught.value.status == 409 and caught.value.code == code, (caught.value.code, caught.value.detail)
    assert store.get(tid) == before          # 거부되면 아무것도 저장되지 않는다(이력 포함)


def field_changes(store, tid):
    return [(h['note'], h['from_value'], h['to_value']) for h in store.get(tid)['history'] if h['action'] == 'field']


def test_not_applicable_is_a_stored_value_with_a_label():
    assert ATTACK_RESULTS == FOUR + ('not_applicable',)
    assert ticket_labels.ATTACK['not_applicable'] == '해당 없음'
    assert TicketPatch(attack_success='not_applicable').attack_success == 'not_applicable'


@pytest.mark.parametrize('verdict', NO_ATTACK)
@pytest.mark.parametrize('attack', FOUR)
def test_false_positive_and_benign_refuse_any_other_attack_result(store, verdict, attack):
    """고친 문제: 오탐·정상 행위인데 공격 결과 '성공'(또는 다른 값)을 저장할 수 있었다."""
    tid = started(store)
    refused('attack_result_not_applicable_only', store, tid, verdict=verdict, attack_success=attack)
    assert pair(store, tid) == ('pending', 'unknown')


@pytest.mark.parametrize('verdict', NO_ATTACK)
def test_false_positive_and_benign_store_not_applicable(store, verdict):
    tid = started(store)
    store.patch(tid, dict(verdict=verdict, attack_success='not_applicable'), ACTOR)
    assert pair(store, tid) == (verdict, 'not_applicable')
    refused('attack_result_not_applicable_only', store, tid, attack_success='succeeded')   # 판정은 그대로 두고 공격 결과만 바꾸는 것도 거부


@pytest.mark.parametrize('verdict', NO_ATTACK)
def test_the_verdict_alone_brings_not_applicable_and_both_changes_are_in_the_history(store, verdict):
    tid = started(store)
    store.patch(tid, dict(attack_success='succeeded'), ACTOR)
    store.patch(tid, dict(verdict=verdict), ACTOR)
    assert pair(store, tid) == (verdict, 'not_applicable')
    assert field_changes(store, tid)[-2:] == [('verdict', 'pending', verdict), ('attack_success', 'succeeded', 'not_applicable')]


@pytest.mark.parametrize('verdict', ['pending', 'true_positive'])
def test_other_verdicts_refuse_not_applicable_and_keep_their_four_values(store, verdict):
    tid = started(store)
    refused('attack_result_reselect', store, tid, verdict=verdict, attack_success='not_applicable')
    if verdict == 'pending':
        refused('attack_result_reselect', store, tid, attack_success='not_applicable')
    for attack in FOUR:
        store.patch(tid, dict(verdict=verdict, attack_success=attack), ACTOR)
        assert pair(store, tid) == (verdict, attack)


@pytest.mark.parametrize('target', ['pending', 'true_positive'])
def test_leaving_false_positive_puts_the_attack_result_back_to_be_chosen_again(store, target):
    tid = started(store)
    store.patch(tid, dict(verdict='false_positive'), ACTOR)
    refused('attack_result_reselect', store, tid, verdict=target, attack_success='not_applicable')
    store.patch(tid, dict(verdict=target), ACTOR)                      # 판정만 보내면 '미확인'으로 돌아간다(다시 고를 값)
    assert pair(store, tid) == (target, 'unknown')
    assert field_changes(store, tid)[-2:] == [('verdict', 'false_positive', target), ('attack_success', 'not_applicable', 'unknown')]
    store.patch(tid, dict(verdict='false_positive'), ACTOR)
    store.patch(tid, dict(verdict=target, attack_success='attempted'), ACTOR)   # 화면은 판정과 새 공격 결과를 함께 보낸다
    assert pair(store, tid) == (target, 'attempted')


def test_switching_between_false_positive_and_benign_keeps_not_applicable(store):
    tid = started(store)
    store.patch(tid, dict(verdict='false_positive'), ACTOR)
    store.patch(tid, dict(verdict='benign'), ACTOR)
    assert pair(store, tid) == ('benign', 'not_applicable')
    assert field_changes(store, tid)[-1] == ('verdict', 'false_positive', 'benign')


def legacy(store, tmp_path, verdict='benign', attack='succeeded'):
    """이 규칙 전에 저장된 꼴(오탐·정상 행위 + 다른 공격 결과)을 DB에 직접 만든다."""
    tid = started(store)
    with sqlite3.connect(tmp_path / 'soc.db') as conn:
        conn.execute('UPDATE tickets SET verdict=?, attack_success=? WHERE id=?', (verdict, attack, tid))
    return tid


def test_a_ticket_stored_before_the_rule_takes_other_edits_and_is_fixed_by_saving_not_applicable(store, tmp_path):
    tid = legacy(store, tmp_path)
    store.patch(tid, dict(title='제목만 고침', recommendation='없음'), ACTOR)          # 판정·공격 결과를 건드리지 않는 저장은 그대로
    assert pair(store, tid) == ('benign', 'succeeded')
    refused('attack_result_not_applicable_only', store, tid, attack_success='blocked')
    store.patch(tid, dict(attack_success='not_applicable'), ACTOR)
    assert pair(store, tid) == ('benign', 'not_applicable')
    assert field_changes(store, tid)[-1] == ('attack_success', 'succeeded', 'not_applicable')


def test_not_applicable_reads_as_text_and_is_counted_nowhere_as_success_or_failure(store):
    tid = started(store)
    before = store.stats()
    store.patch(tid, dict(verdict='false_positive'), ACTOR)
    assert store.stats() == before                                    # 통계는 공격 결과를 세지 않는다
    record = store.get(tid)
    assert ticket_report.build_report(record, record['ticket']['updated_at'])['attack_result'] == '해당 없음'
    change = next(h for h in record['history'] if h['action'] == 'field' and h['note'] == 'attack_success')
    assert ticket_labels.history_text(change, {}) == '공격 결과: 미확인 → 해당 없음'
    assert 'attack_success' not in daily_report.LISTED_FIELDS         # 일일 보고서의 티켓 표
    assert not [c for c in ml_routes.CANDIDATE_COLUMNS if 'attack' in c]   # 재학습 후보 내보내기
