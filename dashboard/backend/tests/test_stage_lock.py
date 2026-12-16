"""Ticket stage lock (2026-11-18 decisions D1·D2·D3·D4·D6): the server refuses what the screen disables.
Store-level tests on a temporary database: no Splunk, no web."""
import pytest

from app.tickets import TicketError, TicketStore

ACTOR = 'analyst'


@pytest.fixture
def store(tmp_path):
    s = TicketStore(tmp_path)
    s.migrate()
    return s


def new_ticket(store):
    return store.create(dict(title='단계 잠금 시험', severity='high', assignee='시험담당'), [], ACTOR)['ticket']['id']


def started(store):
    tid = new_ticket(store)
    store.set_status(tid, 'investigating', None, ACTOR)
    return tid


def refused(code, call, *args):
    with pytest.raises(TicketError) as caught:
        call(*args)
    assert caught.value.status == 409 and caught.value.code == code, (caught.value.code, caught.value.detail)
    return caught.value


def history(store, tid):
    return [h['action'] for h in store.get(tid)['history']]


def escalation_ready(store):
    """Investigating, true positive, attack result and recommendation saved, one memo: everything escalate asks for."""
    tid = started(store)
    store.patch(tid, dict(verdict='true_positive', attack_success='attempted', recommendation='출발지 차단 유지'), ACTOR)
    store.comment(tid, '근거: Suricata Drop 3건', ACTOR)
    return tid


# ---- 접수(new): only the start, the basic fields and evidence (D1·D2)

@pytest.mark.parametrize('field, value', [('verdict', 'benign'), ('attack_success', 'blocked'), ('recommendation', '차단')])
def test_new_ticket_refuses_analysis_fields_until_started(store, field, value):
    tid = new_ticket(store)
    refused('not_started', store.patch, tid, {field: value}, ACTOR)
    ticket = store.get(tid)['ticket']
    assert ticket['status'] == 'new' and history(store, tid) == ['create']


def test_new_ticket_refuses_memo_until_started(store):
    tid = new_ticket(store)
    error = refused('not_started', store.comment, tid, '먼저 남긴 메모', ACTOR)
    assert '분석을 시작한 뒤' in error.detail and history(store, tid) == ['create']


def test_new_ticket_keeps_basic_fields_open(store):
    tid = new_ticket(store)
    store.patch(tid, dict(title='제목 수정', summary='요약', severity='critical', assignee='담당자'), ACTOR)
    ticket = store.get(tid)['ticket']
    assert (ticket['title'], ticket['severity'], ticket['assignee'], ticket['status']) == ('제목 수정', 'critical', '담당자', 'new')


def test_new_ticket_accepts_an_unchanged_analysis_value(store):
    """Sending the stored value is not a change, so it is not refused (the screen sends whole forms)."""
    tid = new_ticket(store)
    store.patch(tid, dict(verdict='pending', attack_success='unknown', title='제목'), ACTOR)
    assert store.get(tid)['ticket']['title'] == '제목'


def test_after_start_analysis_fields_and_memo_are_open(store):
    tid = started(store)
    store.patch(tid, dict(verdict='true_positive', attack_success='blocked', recommendation='없음'), ACTOR)
    store.comment(tid, '분석 메모', ACTOR)
    assert history(store, tid)[-1] == 'comment'


# ---- 이관(D3): true positive + attack result + recommendation + memo + reason, all saved

def test_escalation_needs_a_saved_attack_result(store):
    tid = started(store)
    store.patch(tid, dict(verdict='true_positive', recommendation='차단'), ACTOR)
    store.comment(tid, '메모', ACTOR)
    refused('attack_result_required', store.escalate, tid, '이관 사유', ACTOR)
    assert store.get(tid)['ticket']['status'] == 'investigating'


def test_escalation_needs_a_saved_recommendation(store):
    tid = started(store)
    store.patch(tid, dict(verdict='true_positive', attack_success='succeeded'), ACTOR)
    store.comment(tid, '메모', ACTOR)
    refused('recommendation_required', store.escalate, tid, '이관 사유', ACTOR)
    store.patch(tid, dict(recommendation='   '), ACTOR)
    refused('recommendation_required', store.escalate, tid, '이관 사유', ACTOR)


def test_escalation_needs_a_memo(store):
    tid = started(store)
    store.patch(tid, dict(verdict='true_positive', attack_success='attempted', recommendation='차단'), ACTOR)
    refused('memo_required', store.escalate, tid, '이관 사유', ACTOR)


def test_escalation_keeps_its_old_checks_first(store):
    tid = started(store)
    refused('verdict_required', store.escalate, tid, '이관 사유', ACTOR)
    ready = escalation_ready(store)
    refused('missing_reason', store.escalate, ready, '  ', ACTOR)


def test_escalation_with_everything_saved_goes_through(store):
    tid = escalation_ready(store)
    assert store.escalate(tid, '침해 확인 필요', ACTOR)['ticket']['status'] == 'escalated'


# ---- 종결(D3·D4): verdict + memo in this cycle + reason + no open block request

def test_close_needs_a_memo(store):
    tid = started(store)
    store.patch(tid, dict(verdict='benign'), ACTOR)
    refused('memo_required', store.close, tid, '오탐', ACTOR)
    store.comment(tid, '오탐 근거', ACTOR)
    assert store.close(tid, '오탐', ACTOR)['ticket']['status'] == 'closed'


def test_close_keeps_the_verdict_check_first(store):
    tid = started(store)
    store.comment(tid, '메모', ACTOR)
    refused('verdict_required', store.close, tid, '사유', ACTOR)


def test_reclose_after_reopen_needs_a_new_memo(store):
    tid = started(store)
    store.patch(tid, dict(verdict='benign'), ACTOR)
    store.comment(tid, '첫 근거', ACTOR)
    store.close(tid, '오탐', ACTOR)
    store.reopen(tid, '추가 탐지 확인', ACTOR)
    refused('memo_required', store.close, tid, '다시 종결', ACTOR)
    store.comment(tid, '재개 뒤 근거', ACTOR)
    assert store.close(tid, '다시 종결', ACTOR)['ticket']['status'] == 'closed'


def test_cert_completion_close_counts_the_memo_left_before_escalation(store):
    tid = escalation_ready(store)
    store.escalate(tid, '이관', ACTOR)
    assert store.close(tid, 'CERT 완료', ACTOR)['ticket']['status'] == 'closed'


# ---- 같은 메모(D6): the same text as the last memo is refused, whatever the time between

def test_same_memo_twice_is_refused(store):
    tid = started(store)
    store.comment(tid, '같은 메모', ACTOR)
    refused('duplicate_comment', store.comment, tid, '같은 메모', ACTOR)
    refused('duplicate_comment', store.comment, tid, '  같은 메모  ', ACTOR)
    assert history(store, tid).count('comment') == 1


def test_same_memo_is_refused_across_reopen_and_on_a_closed_ticket(store):
    tid = started(store)
    store.patch(tid, dict(verdict='benign'), ACTOR)
    store.comment(tid, '근거 메모', ACTOR)
    store.close(tid, '오탐', ACTOR)
    refused('duplicate_comment', store.comment, tid, '근거 메모', ACTOR)
    store.reopen(tid, '재검토', ACTOR)
    refused('duplicate_comment', store.comment, tid, '근거 메모', ACTOR)


def test_a_different_memo_or_an_older_one_after_another_is_accepted(store):
    tid = started(store)
    store.comment(tid, 'A', ACTOR)
    store.comment(tid, 'B', ACTOR)
    store.comment(tid, 'A', ACTOR)  # only the last memo is compared
    assert history(store, tid).count('comment') == 3


def test_memo_on_another_ticket_does_not_count(store):
    one, two = started(store), started(store)
    store.comment(one, '같은 문장', ACTOR)
    store.comment(two, '같은 문장', ACTOR)
    store.patch(two, dict(verdict='benign'), ACTOR)
    assert store.close(two, '종결', ACTOR)['ticket']['status'] == 'closed'


# ---- 대응 요청: rules unchanged (D3), still refused before the start

def test_block_request_rules_are_unchanged(store):
    tid = new_ticket(store)
    refused('invalid_transition', store.add_response_request, tid, 'ip_block', '10.10.10.100', '공격 출발지', False, ACTOR)
    tid = started(store)
    ticket = store.add_response_request(tid, 'ip_block', '10.10.10.100', '공격 출발지', False, ACTOR)['ticket']
    assert ticket['status'] == 'response_requested'


# ---- 화면용: 상세에 이번 주기 메모 수(서버 검사와 같은 셈)

def test_detail_carries_memos_this_cycle_like_the_server_check(store):
    tid = started(store)
    assert store.get(tid)['ticket']['memos_this_cycle'] == 0
    store.comment(tid, '첫 메모', ACTOR)
    store.comment(tid, '둘째 메모', ACTOR)
    assert store.get(tid)['ticket']['memos_this_cycle'] == 2
    store.patch(tid, dict(verdict='benign'), ACTOR)
    store.close(tid, '오탐', ACTOR)
    store.reopen(tid, '재검토', ACTOR)
    assert store.get(tid)['ticket']['memos_this_cycle'] == 0
    refused('memo_required', store.close, tid, '다시', ACTOR)
    store.comment(tid, '재개 뒤 메모', ACTOR)
    assert store.get(tid)['ticket']['memos_this_cycle'] == 1
