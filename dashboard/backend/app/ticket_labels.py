"""Korean wording of ticket values and history, in one place: the screen timeline and both report formats use it."""
import re

STATUS = dict(new='접수', investigating='분석 중', response_requested='대응 요청', escalated='CERT 이관', closed='종결')
SEVERITY = dict(critical='Critical', high='High', medium='Medium', low='Low')
VERDICT = dict(pending='확인 중', true_positive='정탐', false_positive='오탐', benign='정상 행위')
ATTACK = dict(unknown='미확인', blocked='차단됨', attempted='시도만', succeeded='성공', not_applicable='해당 없음')
MDR_SEVERITY = dict(critical='Critical', high='High', medium='Medium', low='Low', informational='Informational')
# The 차단 column of an MDR detection (2026-12-03). Falcon's pattern_disposition is a set of bit flags, and 256 is read as
# "the prevention policy was off, so the action was not taken": the console showed 'Policy disabled - Process not killed'
# for 272 (= 16 + 256) on the detection of 2026-12-02 12:08:11. Not confirmed in the vendor's reference.
# The collector stores blocked=true from the kill and quarantine flags alone and what Splunk holds is not changed, so the
# ticket report tells the two apart here, by the same rule as the screens (frontend/src/lib/mdrDetections.js).
MDR_POLICY_DISABLED_BIT = 256
MDR_BLOCK = dict(blocked='차단', policy_disabled='탐지만(정책 꺼짐)', detect_only='탐지만')
REQUEST = dict(requested='처리 대기', done='완료', rejected='거절')
EXPORT_FORMAT = dict(md='Markdown', pdf='PDF')
ACTION = dict(create='생성', status='상태 변경', field='항목 변경', comment='메모', attach_event='근거 추가', attach_mdr='단말 탐지 추가', attach_mdr_detection='단말 탐지 추가(시스템 확인)', response_request='차단 요청',
              response_update='차단 요청 처리', escalate='CERT 이관', cert_ack='CERT 접수 확인', cert_reply='CERT 회신', close='종결', reopen='재개', report_export='보고서 내보내기',
              attach_ai_score='AI 위험도 기록(참고용)')
FIELD = dict(title='제목', summary='요약', severity='심각도', verdict='판정', assignee='담당', attack_success='공격 결과', recommendation='권고 조치')
FIELD_VALUES = dict(severity=SEVERITY, verdict=VERDICT, attack_success=ATTACK)
ENGINE = dict(snort='Snort', suricata='Suricata')
INDEX = dict(fiveeyes_fw='방화벽', fiveeyes_ids='IDS/IPS', fiveeyes_web='웹')
# AI 위험도(실시간 연동 2단계). 저장하는 label만. 화면 문구(frontend/src/lib/ml.js)와 같은 말을 쓴다.
ORIGIN = dict(ai_suspect='AI 미탐 의심')
AI_LABEL = dict(suspect_unpaired='미탐 의심(경보 없는 출발지)', suspect_paired='경보 출발지의 AI 고위험', suspect_pending='IPS 확인 중',
                suspect_unknown='IPS 확인 불가', ref='참고', low='낮음')
AI_IDS_STATE = dict(none='경보 없음', found='경보 있음', pending='확인 중', unknown='확인 불가')
EMPTY = '없음'


def mdr_policy_disabled(disposition):
    """True when the disposition number carries the policy-disabled bit. A missing or unreadable number carries none."""
    text = '' if disposition is None else str(disposition).strip()
    return bool(re.fullmatch('[0-9]+', text)) and int(text) // MDR_POLICY_DISABLED_BIT % 2 == 1


def mdr_block_state(detail):
    """'blocked', 'policy_disabled' or 'detect_only' for a stored detection ({blocked, pattern_disposition})."""
    if str(detail.get('blocked')).strip().lower() != 'true':
        return 'detect_only'
    return 'policy_disabled' if mdr_policy_disabled(detail.get('pattern_disposition')) else 'blocked'


def mdr_block_text(detail):
    return MDR_BLOCK[mdr_block_state(detail)]


def _change(name, before, after, values=None):
    values = values or {}
    shown = lambda v: EMPTY if v in (None, '') else values.get(v, v)
    return f'{name}: {shown(before)} → {shown(after)}'


def _with_note(text, note):
    return f'{text} · {note}' if note else text


def event_line(event):
    """When, seen by what, what it did, what it was. event_key is for machines and stays in the report's appendix."""
    detail = event.get('detail') or {}
    who = ENGINE.get(event.get('engine')) or INDEX.get(event.get('index')) or event.get('index') or '—'
    return ' · '.join(str(v) for v in (kst_text(event.get('event_time')), who, detail.get('action_label') or event.get('action') or '—',
                                       event.get('signature') or detail.get('summary') or '—'))


def history_text(entry, events_by_key):
    """What one history row says, without the action name, which is shown next to it."""
    action, before, after, note = entry['action'], entry['from_value'], entry['to_value'], entry['note']
    if action == 'create':
        return note or ''
    if action == 'field':
        return _change(FIELD.get(note, note), before, after, FIELD_VALUES.get(note))
    if action == 'attach_event':
        event = events_by_key.get(after)
        return event_line(event) if event else f'이벤트 시각 {kst_text(note)}'
    if action == 'attach_mdr':
        return _with_note(f'단말 탐지 {kst_text(after)}', note)
    if action == 'attach_mdr_detection':
        return _with_note('단말 탐지(시스템 확인)', note)
    if action in ('status', 'escalate', 'close', 'reopen'):
        return _with_note(_change('상태', before, after, STATUS), note)
    if action == 'response_request':
        return f'{after} · {note}'
    if action == 'response_update':
        return _with_note(_change('처리 결과', before, after, REQUEST), note)
    if action == 'cert_reply':
        return after or ''
    if action == 'cert_ack':
        return _with_note(f'접수자: {after}', note)
    if action == 'attach_ai_score':
        return note or ''
    if action == 'report_export':
        return f'형식: {EXPORT_FORMAT[after]}' if after in EXPORT_FORMAT else '형식 미기록'
    return note or ''


def kst_text(iso):
    """Stored times are KST ISO 8601 with seconds."""
    return f'{iso[:19].replace("T", " ")} (KST)' if iso else '—'


def duration_text(seconds):
    seconds = max(0, int(seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = [f'{n}{unit}' for n, unit in ((days, '일'), (hours, '시간'), (minutes, '분'), (secs, '초')) if n]
    return ' '.join(parts) or '0초'
