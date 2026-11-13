"""P6-8 관제 종결(SOC close): the single definition used by list/detail/stats/daily report.
These are pure-unit tests of app.tickets.soc_close — no DB, no web."""
from app.tickets import soc_close

T = '+09:00'


def at(h, m=0, s=0, day=6):
    return f'2026-11-{day:02d}T{h:02d}:{m:02d}:{s:02d}{T}'


def hist(*triples):
    """Each triple is (at, action, to_value)."""
    return [dict(id=i, ticket_id='T', at=a, actor='analyst', action=action, from_value=None, to_value=to, note=None)
            for i, (a, action, to) in enumerate(triples, 1)]


def tk(created=at(13, 8, 40), **extra):
    return dict(id='T', created_at=created, status='new', **extra)


def test_escalated_then_closed_uses_the_escalation_time_and_does_not_move():
    h = hist((at(13, 8, 40), 'create', 'new'), (at(13, 11), 'status', 'investigating'),
             (at(13, 13, 59), 'escalate', 'escalated'), (at(13, 22, 27), 'cert_reply', '회신'),
             (at(13, 23, 14), 'close', 'closed'))
    r = soc_close(tk(), h)
    assert r['soc_close_kind'] == 'escalated' and r['soc_closed_at'] == at(13, 13, 59)
    assert r['soc_duration_sec'] == 5 * 60 + 19 and r['soc_open'] is False and r['soc_reopened'] is False


def test_closed_without_escalation_uses_the_close_time():
    h = hist((at(13), 'create', 'new'), (at(13, 5), 'status', 'investigating'), (at(13, 30), 'close', 'closed'))
    r = soc_close(tk(created=at(13)), h)
    assert r['soc_close_kind'] == 'closed' and r['soc_closed_at'] == at(13, 30) and r['soc_duration_sec'] == 1800


def test_open_ticket_has_no_soc_close():
    new_only = soc_close(tk(), hist((at(13), 'create', 'new')))
    investigating = soc_close(tk(), hist((at(13), 'create', 'new'), (at(13, 5), 'status', 'investigating')))
    for r in (new_only, investigating):
        assert r['soc_open'] is True and r['soc_closed_at'] is None and r['soc_close_kind'] is None and r['soc_duration_sec'] is None


def test_response_requested_is_open():
    h = hist((at(13), 'create', 'new'), (at(13, 5), 'status', 'investigating'), (at(13, 10), 'status', 'response_requested'))
    assert soc_close(tk(), h)['soc_open'] is True


def test_reopen_then_close_without_reescalation_is_self_closed():
    h = hist((at(12), 'create', 'new'), (at(12, 5), 'status', 'investigating'), (at(12, 30), 'escalate', 'escalated'),
             (at(13), 'close', 'closed'), (at(14), 'reopen', 'investigating'), (at(15), 'close', 'closed'))
    r = soc_close(tk(created=at(12)), h)
    # Not the stale earlier escalation: after the last reopen there was no escalation, so it is 자체 종결 at 15:00.
    assert r['soc_close_kind'] == 'closed' and r['soc_closed_at'] == at(15) and r['soc_reopened'] is True
    assert r['soc_duration_sec'] == 3 * 3600


def test_reopen_then_reescalate_uses_the_escalation_after_the_reopen():
    h = hist((at(12), 'create', 'new'), (at(12, 5), 'status', 'investigating'), (at(12, 30), 'escalate', 'escalated'),
             (at(13), 'close', 'closed'), (at(14), 'reopen', 'investigating'), (at(14, 10), 'status', 'response_requested'),
             (at(14, 40), 'escalate', 'escalated'))
    r = soc_close(tk(created=at(12)), h)
    assert r['soc_close_kind'] == 'escalated' and r['soc_closed_at'] == at(14, 40) and r['soc_reopened'] is True


def test_as_of_reconstructs_the_moment():
    # Escalated on the 6th at 13:13:59.
    h = hist((at(13, 8, 40), 'create', 'new'), (at(13, 11), 'status', 'investigating'), (at(13, 13, 59), 'escalate', 'escalated'))
    prev_end = at(23, 59, 59, day=5)   # the day before the escalation
    day_end = at(23, 59, 59, day=6)    # the escalation day
    assert soc_close(tk(), h, as_of=prev_end)['soc_open'] is True
    same = soc_close(tk(), h, as_of=day_end)
    assert same['soc_close_kind'] == 'escalated' and same['soc_closed_at'] == at(13, 13, 59)


def test_as_of_with_a_reopened_ticket():
    h = hist((at(12), 'create', 'new'), (at(12, 5), 'status', 'investigating'), (at(12, 30), 'escalate', 'escalated'),
             (at(13), 'close', 'closed'), (at(14), 'reopen', 'investigating'), (at(15), 'close', 'closed'))
    # Between the reopen and the final close the ticket is SOC-open again.
    assert soc_close(tk(created=at(12)), h, as_of=at(14, 30))['soc_open'] is True
    assert soc_close(tk(created=at(12)), h, as_of=at(13, 30))['soc_close_kind'] == 'escalated'  # right after first escalate
    assert soc_close(tk(created=at(12)), h, as_of=at(23, 59, 59))['soc_close_kind'] == 'closed'


def test_duration_boundaries_zero_and_over_a_day():
    zero = hist((at(13), 'create', 'new'), (at(13), 'status', 'investigating'), (at(13), 'close', 'closed'))
    assert soc_close(tk(created=at(13)), zero)['soc_duration_sec'] == 0
    span = hist((at(10, day=6), 'create', 'new'), (at(10, day=6), 'status', 'investigating'), (at(11, day=8), 'close', 'closed'))
    assert soc_close(tk(created=at(10, day=6)), span)['soc_duration_sec'] == 2 * 86400 + 3600


def test_mdr_ticket_uses_the_same_rule():
    # soc_close never reads source: an MDR ticket is classified by the same history.
    h = hist((at(13), 'create', 'new'), (at(13, 5), 'status', 'investigating'), (at(13, 20), 'escalate', 'escalated'))
    assert soc_close(tk(created=at(13), source='mdr'), h)['soc_close_kind'] == 'escalated'
