"""Ticket records in SQLite. No web framework here: routes live in ticket_routes.py.

Every change and its history row commit in one transaction. Status rules are enforced here,
so no caller can skip them.
"""
import hashlib
import ipaddress
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from . import queries_mdr, ticket_labels
from .settings_rules import KST, RULES

MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / 'migrations'
MIGRATION_NAME = re.compile(r'^(\d{4})_[a-z0-9_]+\.sql$')

SEVERITIES = ('critical', 'high', 'medium', 'low')
VERDICTS = ('pending', 'true_positive', 'false_positive', 'benign')
STATUSES = ('new', 'investigating', 'response_requested', 'escalated', 'closed')
ATTACK_RESULTS = ('unknown', 'blocked', 'attempted', 'succeeded', 'not_applicable')
# A verdict that says "not an attack" has no attack result: it is stored as not_applicable, and not_applicable is stored with
# no other verdict. pending and true_positive keep the four values they had. The screen offers the same choices.
NO_ATTACK_VERDICTS = ('false_positive', 'benign')
ATTACK_NOT_APPLICABLE = 'not_applicable'

# MDR (CrowdStrike Falcon) detections the analyst enters by hand: not backend-verified, kept apart from ticket_events.
MDR_SEVERITIES = ('critical', 'high', 'medium', 'low', 'informational')
MDR_HOST = re.compile(r'^[A-Za-z0-9-]{1,63}$')
MDR_SHA256 = re.compile(r'^[0-9a-fA-F]{64}$')
MDR_CONSOLE_PREFIX = 'https://falcon.us-2.crowdstrike.com/'
MDR_DETECTION_MAX = 200
MDR_NOTE_MAX = 1000
MDR_FUTURE_MARGIN_SECONDS = 300
MAX_MDR_ALERTS_PER_REQUEST = 50

# N3: Splunk 검증 MDR 탐지는 ticket_events에 저장한다(마이그레이션 없음).
# 판별 단일 기준 = event_index 하나. 저장 키는 'mdr:<detection_key>'(형식 자기식별, v1. 네트워크 키와 불일치).
MDR_EVENT_INDEX = queries_mdr.MDR_INDEX                 # 'fiveeyes_mdr'
MDR_EVENT_SOURCETYPE = queries_mdr.MDR_SOURCETYPE       # 'fiveeyes:mdr:alert'
MDR_KEY_PREFIX = 'mdr:'
MDR_DETECTION_KEY = re.compile(r'^[0-9a-fA-F]{64}$')
MAX_MDR_DETECTIONS_PER_REQUEST = 50
MDR_RECONCILE_MARGIN_SECONDS = 180  # 단말+SHA256 일치 시 이 이내면 '일치', 넘으면 '시각 차이'(초 단위 표시)
STATUS_LABELS = ticket_labels.STATUS
TRANSITIONS = {
    'new': {'investigating'},
    'investigating': {'response_requested', 'escalated', 'closed'},
    'response_requested': {'escalated', 'closed'},
    'escalated': {'closed'},
    'closed': {'investigating'},
}
PATCH_FIELDS = ('title', 'summary', 'severity', 'verdict', 'assignee', 'attack_success', 'recommendation')
# Stage lock (2026-11-18 decisions D1·D2): in 'new' only [분석 시작], the basic fields (title, summary, severity, assignee) and
# evidence are open. The analysis fields below and memos wait for the start; the screen disables them the same way.
ANALYSIS_FIELDS = ('verdict', 'attack_success', 'recommendation')

# D5 (2026-11-19): who may be the assignee when analysis starts. The roster is a file in the ticket data directory (SOC_DATA_DIR),
# outside Git, so real names are never committed; the team lead keeps it. It is read again whenever the file changes, so an edit
# needs no restart. No file means no roster yet: then only an empty assignee is refused (the screen says the roster is missing).
ASSIGNEE_ROSTER_FILE = 'assignees.yaml'
ASSIGNEE_ROSTER_MAX = 50
ASSIGNEE_MAX = 64
# D8 (2026-11-19): at most this many possible duplicate tickets are shown before a new MDR ticket.
MDR_SIMILAR_MAX = 10

# Sub-steps of an escalation, in the order the screen groups them.
ESCALATION_STAGES = ('ack_wait', 'acked', 'replied', 'closed')
RECENT_CLOSED_DAYS = 7
ACK_FUTURE_MARGIN_SECONDS = 300
MAX_EVENTS_PER_REQUEST = 50
RAW_EXCERPT_MAX = 4096
KEY_PATTERN = re.compile(r'^v1\.([a-z0-9_]{1,64})\.(\d{1,11})\.([0-9a-f]{64})$')

# AI 미탐 의심 티켓(실시간 연동 2단계, 마이그레이션 0004). origin은 이 티켓에만 있고, 네트워크·MDR 티켓은 0004 전과 같은 응답이다.
AI_ORIGIN = 'ai_suspect'
AI_UNPAIRED = 'suspect_unpaired'
# E4: 판정 → 후보 목록. 정탐은 룰 후보(IPS 담당 전달용), 오탐·정상 행위는 재학습 정상 후보. 학습에 자동으로 쓰지 않는다.
# pending(2026-12-04): 판정 전인 AI 미탐 의심 티켓. Dashboard AI 의심 요청 칸의 '판정 대기'가 여는 목록이다.
AI_CANDIDATE_VERDICTS = dict(rule=('true_positive',), normal=('false_positive', 'benign'), pending=('pending',))
AI_CANDIDATE_MAX = 1000
_AI_SCORE_INSERT = (
    'INSERT INTO ticket_ai_scores (ticket_id, event_key, event_time, record_key, src, method, path, query, risk, band, label, threshold,'
    ' evidence_json, evidence_status, ids_state, ids_count, ids_unit, ids_checked_at, pairing_version, model_sha256, code_sha256, scored_at,'
    ' attached_by, attached_at)'
    ' VALUES (:ticket_id, :event_key, :event_time, :record_key, :src, :method, :path, :query, :risk, :band, :label, :threshold,'
    ' :evidence_json, :evidence_status, :ids_state, :ids_count, :ids_unit, :ids_checked_at, :pairing_version, :model_sha256, :code_sha256, :scored_at,'
    ' :actor, :at) ON CONFLICT (ticket_id, event_key) DO NOTHING')  # 중복만 건너뛴다(CHECK 위반은 오류: OR IGNORE를 쓰지 않음)

# 네트워크 근거와 MDR 검증 탐지가 같은 표(ticket_events)에 들어가므로 INSERT는 하나로 공유한다.
_TICKET_EVENT_INSERT = (
    'INSERT OR IGNORE INTO ticket_events (ticket_id, event_key, event_index, sourcetype, event_time, engine, action, src, dst, dport, proto,'
    ' signature, sid, threat_type, raw_excerpt, occurrences, detail_json, attached_by, attached_at)'
    ' VALUES (:ticket_id, :event_key, :event_index, :sourcetype, :event_time, :engine, :action, :src, :dst, :dport, :proto,'
    ' :signature, :sid, :threat_type, :raw_excerpt, :occurrences, :detail_json, :actor, :at)')


class TicketError(Exception):
    """An expected refusal. code lets a client react without parsing the Korean message.
    extra carries structured data for the client (e.g. the other ticket id for an on_other_ticket warning)."""
    def __init__(self, status, detail, code=None, extra=None):
        super().__init__(detail)
        self.status, self.detail, self.code, self.extra = status, detail, code, extra


class TicketDbError(Exception):
    """The database cannot be used by this version of the code."""


def now_kst():
    return datetime.now(KST).isoformat(timespec='seconds')


def epoch_to_kst(epoch):
    return datetime.fromtimestamp(float(epoch), KST).isoformat(timespec='seconds')


def make_event_key(index, epoch, raw):
    """A pointer to a Splunk event, not a claim about it: the content is always read back from Splunk."""
    return f'v1.{index}.{int(float(epoch))}.{hashlib.sha256(raw.encode()).hexdigest()}'


def parse_event_key(key, allowed_indexes):
    match = KEY_PATTERN.fullmatch(key)
    if not match or match.group(1) not in allowed_indexes:
        raise TicketError(422, '허용되지 않은 event_key입니다')
    return match.group(1), int(match.group(2)), match.group(3)


def snapshot_event(key, row):
    """What a ticket keeps of one decorated event. Only ever built from a row Splunk returned to the backend."""
    raw = row.get('_raw') or ''
    excerpt = raw[:RAW_EXCERPT_MAX]
    detail = {k: v for k, v in row.items() if not k.startswith('evidence_') and k != 'occurrences'}
    detail.update(_raw=excerpt, raw_truncated=len(raw) > RAW_EXCERPT_MAX, event_key=key)
    return dict(event_key=key, event_index=row.get('index'), sourcetype=row.get('sourcetype'), event_time=epoch_to_kst(row['_time']),
                engine=row.get('engine'), action=row.get('n_action'), src=row.get('n_src'), dst=row.get('n_dst'), dport=row.get('n_dport'),
                proto=row.get('n_proto'), signature=row.get('signature'), sid=row.get('sid'), threat_type=row.get('threat_type'),
                raw_excerpt=excerpt, occurrences=int(row.get('occurrences') or 1), detail_json=json.dumps(detail, ensure_ascii=False))


def event_defaults(row):
    """Primary addresses and label of a new ticket. A reply alert is credited the way the traffic really went."""
    actor = row.get('actor')
    if actor:
        return dict(primary_src=actor.get('ip'), primary_dst=actor.get('server'), attacker_label=actor.get('label'))
    return dict(primary_src=row.get('n_src'), primary_dst=row.get('n_dst'), attacker_label=row.get('src_label'))


def mdr_ticket_severity(vendor_severity):
    """The ticket's own severity defaults to the vendor's; CrowdStrike's 'informational' maps to our lowest tier."""
    return 'low' if vendor_severity == 'informational' else vendor_severity


def mdr_title_default(host, detection):
    """MDR 티켓 기본 제목 '<단말> · <탐지명>'(≤200). MDR-1 프런트 mdrTitleDefault와 같은 규칙."""
    h, d = (host or '').strip(), (detection or '').strip()
    sep = ' · ' if h and d else ''
    return f'{h}{sep}{d}'.strip()[:200]


def mdr_detection_label(tactic, technique, name):
    """콘솔식 기본 표기 '<tactic> via <technique>'(예: Malware via Malicious File). 둘 중 하나라도 없으면 API name으로."""
    t, k = (tactic or '').strip(), (technique or '').strip()
    return f'{t} via {k}' if t and k else (name or '').strip()


def _vendor_severity_of(detail):
    """재조회한 MDR 행의 severity_name을 티켓 vendor 심각도로. 모르는 값이면 medium."""
    sev = (detail.get('severity_name') or '').strip().lower()
    return sev if sev in MDR_SEVERITIES else 'medium'


def is_mdr_event(row):
    """이 ticket_events 행이 MDR 검증 탐지인지. 단일 기준은 event_index 하나뿐(접두어·엔진으로 판별하지 않는다)."""
    return row.get('event_index') == MDR_EVENT_INDEX


def snapshot_mdr_detection(detection_key, row):
    """Splunk에서 재조회해 확인된 MDR 탐지 1건 → ticket_events 행(dict).
    event_index=fiveeyes_mdr(판별 기준), event_key='mdr:<detection_key>', event_time은 _time 기준(기존 행과 같은 KST 형식).
    네트워크 전용 열(src/dst/dport/proto/sid)은 비우고, MDR 값은 허용 목록만 detail_json에 둔다."""
    detail = queries_mdr.decorate_mdr(row)
    detail['detection_key'] = detection_key
    blocked = str(row.get('blocked')).strip().lower() == 'true'
    return dict(
        event_key=MDR_KEY_PREFIX + detection_key,
        event_index=MDR_EVENT_INDEX,
        sourcetype=MDR_EVENT_SOURCETYPE,
        event_time=epoch_to_kst(row['_time']),
        engine='mdr',
        action='blocked' if blocked else 'detect_only',
        src=None, dst=None, dport=None, proto=None,
        signature=row.get('detection_name'), sid=None, threat_type=row.get('tactic'),
        raw_excerpt='', occurrences=1,
        detail_json=json.dumps(detail, ensure_ascii=False),
    )


def mdr_reconcile(alerts, rows, margin=MDR_RECONCILE_MARGIN_SECONDS):
    """근거 재확인(순수 함수, DB 미기록). 수동 기록(alerts)마다 Splunk 행(rows)에서 단말+SHA256 일치를 찾아 판정.
    판정: 'match'(일치, |시각차|≤margin) / 'time_diff'(단말+SHA256 일치하나 시각 차이) / 'absent'(없음).
    시각 차이는 초 단위(diff_seconds, 양수=Splunk가 더 나중)."""
    by_pair = {}
    for r in rows:
        host = (r.get('hostname') or '').strip().lower()
        sha = (r.get('file_sha256') or '').strip().lower()
        if host and sha and r.get('_time') is not None:
            by_pair.setdefault((host, sha), []).append(r)
    out = []
    for a in alerts:
        host = (a.get('host_name') or '').strip().lower()
        sha = (a.get('file_sha256') or '').strip().lower()
        if not sha:
            out.append(dict(id=a['id'], verdict='absent', reason='no_sha', diff_seconds=None, matched_time=None))
            continue
        candidates = by_pair.get((host, sha))
        if not candidates:
            out.append(dict(id=a['id'], verdict='absent', reason='not_found', diff_seconds=None, matched_time=None))
            continue
        detected = datetime.fromisoformat(a['detected_at']).timestamp()
        best = min(candidates, key=lambda r: abs(float(r['_time']) - detected))
        diff = int(round(float(best['_time']) - detected))
        verdict = 'match' if abs(diff) <= margin else 'time_diff'
        out.append(dict(id=a['id'], verdict=verdict, reason=None, diff_seconds=diff, matched_time=epoch_to_kst(best['_time'])))
    return out


def parse_mdr_time(value, now):
    """An analyst-entered Falcon detection time (KST, to the second). A clock far ahead of the server is refused."""
    text = (value or '').strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise TicketError(422, '탐지 시각 형식이 올바르지 않습니다 (예: 2026-11-12T15:39:36)', 'invalid_detected_at')
    parsed = parsed.replace(tzinfo=KST) if parsed.tzinfo is None else parsed.astimezone(KST)
    if (parsed - datetime.fromisoformat(now)).total_seconds() > MDR_FUTURE_MARGIN_SECONDS:
        raise TicketError(422, '탐지 시각이 현재 서버 시각보다 5분 넘게 미래입니다', 'future_detected_at')
    return parsed.isoformat(timespec='seconds')


def normalize_mdr_alert(alert, now):
    """One analyst-entered MDR detection, validated and cleaned. Raises TicketError on bad input.
    Nothing here reaches CrowdStrike or SK쉴더스: the values are stored exactly as the analyst typed them."""
    host = (alert.get('host_name') or '').strip()
    if not MDR_HOST.fullmatch(host):
        raise TicketError(422, '단말 이름은 영문·숫자·하이픈 1~63자여야 합니다', 'invalid_host')
    severity = alert.get('vendor_severity')
    if severity not in MDR_SEVERITIES:
        raise TicketError(422, '허용되지 않은 심각도입니다', 'invalid_vendor_severity')
    detection = (alert.get('detection_name') or '').strip()
    if not detection or len(detection) > MDR_DETECTION_MAX:
        raise TicketError(422, f'탐지명을 1~{MDR_DETECTION_MAX}자로 입력하세요', 'invalid_detection_name')
    sha = (alert.get('file_sha256') or '').strip()
    if sha and not MDR_SHA256.fullmatch(sha):
        raise TicketError(422, 'SHA256은 64자리 16진수여야 합니다', 'invalid_sha256')
    url = (alert.get('console_url') or '').strip()
    if url and not url.startswith(MDR_CONSOLE_PREFIX):
        raise TicketError(422, '콘솔 URL은 Falcon 콘솔 주소로 시작해야 합니다', 'invalid_console_url')
    note = (alert.get('note') or '').strip()
    if len(note) > MDR_NOTE_MAX:
        raise TicketError(422, f'메모는 {MDR_NOTE_MAX}자 이내로 입력하세요', 'invalid_note')
    return dict(detected_at=parse_mdr_time(alert.get('detected_at'), now), host_name=host, vendor_severity=severity,
                detection_name=detection, file_sha256=sha.lower() or None, console_url=url or None, note=note or None)


def normalize_block_target(target, confirm_internal):
    """Returns (address, is_internal). Internal or LAB addresses need a second, explicit request."""
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError:
        raise TicketError(422, '차단 대상은 IP 주소여야 합니다')
    if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local or address.is_reserved:
        raise TicketError(422, '차단할 수 없는 종류의 주소입니다')
    text = str(address)
    if text in {a.ip for a in RULES.attackers}:
        return text, False
    internal = address.is_private or text in set(RULES.known_hosts) or text in (RULES.victim, RULES.siem, RULES.wan_vip)
    if internal and not confirm_internal:
        raise TicketError(409, f'{text}은(는) 내부 주소입니다. 차단하면 내부 통신이 끊길 수 있습니다. 확인 후 다시 요청하세요',
                          'confirm_internal')
    return text, internal


def _need_text(value, message):
    text = (value or '').strip()
    if not text:
        raise TicketError(409, message, 'missing_reason')
    return text


def _require_transition(current, target):
    if target not in TRANSITIONS[current]:
        raise TicketError(409, f"'{STATUS_LABELS[current]}' 상태에서 '{STATUS_LABELS[target]}'(으)로 바꿀 수 없습니다", 'invalid_transition')


def _with_attack_rule(ticket, changes, changed):
    """The verdict and the attack result as they would be stored together (NO_ATTACK_VERDICTS). changes is what was sent,
    changed what differs from the stored ticket. A request that changes neither is left alone, so a ticket stored before
    this rule still takes its other edits.

    - false_positive or benign: only not_applicable. Sent without an attack result, the verdict brings it along; sent with
      another one, the whole request is refused.
    - pending or true_positive: never not_applicable. A verdict sent alone that leaves false_positive or benign puts the
      attack result back to unknown, to be chosen again; not_applicable sent with it is refused.
    """
    if 'verdict' not in changed and 'attack_success' not in changed:
        return changed
    verdict = changed.get('verdict', ticket['verdict'])
    sent = 'attack_success' in changes
    attack = changes['attack_success'] if sent else ticket['attack_success']
    if verdict in NO_ATTACK_VERDICTS and attack != ATTACK_NOT_APPLICABLE:
        if sent:
            raise TicketError(409, "오탐·정상 행위 판정의 공격 결과는 '해당 없음'으로만 저장할 수 있습니다", 'attack_result_not_applicable_only')
        return dict(changed, attack_success=ATTACK_NOT_APPLICABLE)
    if verdict not in NO_ATTACK_VERDICTS and attack == ATTACK_NOT_APPLICABLE:
        if sent:
            raise TicketError(409, "공격 결과 '해당 없음'은 오탐·정상 행위 판정에만 저장할 수 있습니다. 공격 결과를 다시 고르세요", 'attack_result_reselect')
        return dict(changed, attack_success='unknown')
    return changed


def _require_started(ticket, what):
    if ticket['status'] == 'new':
        raise TicketError(409, f'분석을 시작한 뒤 {what}', 'not_started')


def _memos_this_cycle(conn, ticket_id):
    """Memos since the last reopen, or since creation if never reopened (decision D4): a re-close needs new grounds."""
    last_reopen = conn.execute("SELECT COALESCE(MAX(id), 0) FROM ticket_history WHERE ticket_id=? AND action='reopen'", (ticket_id,)).fetchone()[0]
    return conn.execute("SELECT COUNT(*) FROM ticket_history WHERE ticket_id=? AND action='comment' AND id>?", (ticket_id, last_reopen)).fetchone()[0]


def _require_memo(conn, ticket_id, step):
    if not _memos_this_cycle(conn, ticket_id):
        raise TicketError(409, f'근거 메모를 1건 이상 저장한 뒤 {step}할 수 있습니다', 'memo_required')


def parse_assignee_roster(text):
    """The roster file's text → names in file order. Form: 'assignees:' with a list of names. ValueError says what is wrong."""
    data = yaml.safe_load(text) if text.strip() else None
    if not isinstance(data, dict) or not isinstance(data.get('assignees'), list):
        raise ValueError("'assignees:' 아래에 이름 목록이 있어야 합니다")
    names = []
    for item in data['assignees']:
        name = item.strip() if isinstance(item, str) else ''
        if not name or len(name) > ASSIGNEE_MAX:
            raise ValueError(f'이름은 1~{ASSIGNEE_MAX}자 글자여야 합니다')
        names.append(name)
    if not names:
        raise ValueError('이름이 1개 이상 있어야 합니다')
    if len(names) > ASSIGNEE_ROSTER_MAX:
        raise ValueError(f'이름은 {ASSIGNEE_ROSTER_MAX}개까지입니다')
    if len(set(names)) != len(names):
        raise ValueError('같은 이름이 두 번 있습니다')
    return names


def mdr_similar_key(hostname, label):
    """D8 duplicate test: the same host (Windows names ignore case) and the same console-style detection name."""
    return ((hostname or '').strip().casefold(), (label or '').strip().casefold())


def _seconds(earlier, later):
    return int((datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds())


SOC_OPEN_STATUSES = ('new', 'investigating', 'response_requested')


def soc_close(ticket, history, as_of=None):
    """관제 종결 (SOC close): the one definition of when SOC work on a ticket ended. Computed, never stored.

    If, since the ticket's last reopen, it was escalated to CERT, SOC-close = that escalation time (kind 'escalated',
    = CERT 이관) and it does not move when CERT later completes (escalated→closed). If it was closed without escalation,
    SOC-close = the close time (kind 'closed', = 종결). Otherwise the ticket is still SOC-open.

    as_of (KST ISO text) reconstructs the value at a past moment: history entries at or after as_of are ignored, so the
    daily report's end-of-day view uses this same function. Times are one KST offset and a fixed format, so the text
    compares correctly. history needs each row's 'at'/'action'/'to_value' (and 'id' to break ties)."""
    status, cyc_escalated_at, cyc_closed_at, reopened = 'new', None, None, False
    for entry in sorted(history, key=lambda e: (e['at'], e.get('id') or 0)):
        if as_of is not None and entry['at'] >= as_of:
            break
        action = entry['action']
        if action in ('create', 'status'):
            status = entry['to_value']
        elif action == 'escalate':
            status, cyc_escalated_at = 'escalated', entry['at']
        elif action == 'close':
            status, cyc_closed_at = 'closed', entry['at']
        elif action == 'reopen':
            status, cyc_escalated_at, cyc_closed_at, reopened = 'investigating', None, None, True
    if status in ('escalated', 'closed') and (cyc_escalated_at or cyc_closed_at):
        closed_at, kind = (cyc_escalated_at, 'escalated') if cyc_escalated_at else (cyc_closed_at, 'closed')
        return dict(soc_closed_at=closed_at, soc_close_kind=kind, soc_duration_sec=_seconds(ticket['created_at'], closed_at),
                    soc_open=False, soc_reopened=reopened)
    return dict(soc_closed_at=None, soc_close_kind=None, soc_duration_sec=None, soc_open=True, soc_reopened=reopened)


def _history_for(conn, ids):
    """{ticket_id: [history rows oldest first]} for the given ids, one query. Empty dict for no ids."""
    out = {}
    ids = list(ids)
    if not ids:
        return out
    marks = ','.join('?' * len(ids))
    for r in conn.execute(f'SELECT * FROM ticket_history WHERE ticket_id IN ({marks}) ORDER BY id', ids):
        out.setdefault(r['ticket_id'], []).append(dict(r))
    return out


def _open_requests_for(conn, ids):
    """{ticket_id: open(status='requested') block-request count} for the given ids, one query. Empty dict for no ids.
    The id list is parameter-bound, never interpolated."""
    ids = list(ids)
    if not ids:
        return {}
    marks = ','.join('?' * len(ids))
    return {r['ticket_id']: r['n'] for r in conn.execute(
        f"SELECT ticket_id, COUNT(*) AS n FROM response_requests WHERE status='requested' AND ticket_id IN ({marks}) GROUP BY ticket_id", ids)}


def escalation_state(ticket, now, wait_minutes):
    """None unless the ticket is escalated, or was closed after escalating. Times are from the server, so a wrong PC clock cannot change them."""
    escalated_at = ticket.get('escalated_at')
    if not escalated_at or ticket['status'] not in ('escalated', 'closed'):
        return None
    closed = ticket['status'] == 'closed'
    replied_at = ticket.get('cert_reply_at')
    stage = 'closed' if closed else 'replied' if replied_at else 'acked' if ticket.get('cert_ack_at') else 'ack_wait'
    waiting = stage in ('ack_wait', 'acked')
    # The clock stops once there is an answer or the ticket is closed.
    elapsed = _seconds(escalated_at, replied_at or ticket['closed_at'] or now)
    return dict(stage=stage, escalated_at=escalated_at, elapsed_seconds=max(0, elapsed), waiting_reply=waiting,
                overdue=waiting and elapsed > wait_minutes * 60, wait_minutes=wait_minutes)


def _public(ticket):
    """0004 전과 같은 응답: origin은 AI 미탐 의심 티켓에만 싣는다(네트워크·MDR 티켓의 NULL은 뺀다)."""
    if ticket.get('origin') is None:
        ticket.pop('origin', None)
    return ticket


class TicketStore:
    def __init__(self, data_dir, migrations_dir=MIGRATIONS_DIR, wait_minutes=30):
        self.wait_minutes = wait_minutes
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / 'soc.db'
        self.migrations_dir = Path(migrations_dir)
        self._roster_cache = None

    def assignee_roster(self):
        """D5 roster: dict(configured, names, error). configured is False when the file does not exist (no roster yet).
        A file that cannot be read or has the wrong form gives error; analysis then cannot start until it is fixed."""
        path = self.data_dir / ASSIGNEE_ROSTER_FILE
        try:
            stat = path.stat()
        except FileNotFoundError:
            return dict(configured=False, names=[], error=None)
        except OSError as error:
            return dict(configured=True, names=[], error=f'{ASSIGNEE_ROSTER_FILE}: {error.strerror or error}')
        mark = (stat.st_mtime_ns, stat.st_size)
        if self._roster_cache and self._roster_cache[0] == mark:
            return dict(self._roster_cache[1])
        try:
            state = dict(configured=True, names=parse_assignee_roster(path.read_text(encoding='utf-8')), error=None)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as error:
            reason = str(error).splitlines()[0] if isinstance(error, ValueError) else type(error).__name__
            state = dict(configured=True, names=[], error=f'{ASSIGNEE_ROSTER_FILE}: {reason}')
        self._roster_cache = (mark, state)
        return dict(state)

    def _require_assignee(self, assignee, missing, outside):
        """D5: the assignee must be on the roster (or, with no roster yet, must not be empty). The messages say what to do."""
        roster = self.assignee_roster()
        if roster['error']:
            raise TicketError(503, f"담당 명단 파일을 읽지 못했습니다({roster['error']}). 명단을 고친 뒤 다시 시도하세요", 'assignee_roster_invalid')
        name = (assignee or '').strip()
        if not name:
            raise TicketError(409, missing, 'assignee_required')
        if roster['configured'] and name not in roster['names']:
            raise TicketError(409, outside.format(name=name), 'assignee_required')
        return name

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        return conn

    def migrate(self):
        """Bring the schema to the newest script. An existing database is copied first; a failed script rolls back."""
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        scripts = sorted((int(MIGRATION_NAME.match(p.name).group(1)), p) for p in self.migrations_dir.iterdir() if MIGRATION_NAME.match(p.name))
        conn = self._connect()
        try:
            if conn.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise TicketDbError('WAL 모드를 켤 수 없습니다')
            conn.execute('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)')
            current = conn.execute('SELECT COALESCE(MAX(version), 0) FROM schema_version').fetchone()[0]
            latest = scripts[-1][0] if scripts else 0
            if current > latest:
                raise TicketDbError(f'DB 스키마 v{current}가 코드가 아는 v{latest}보다 새롭습니다')
            pending = [(v, p) for v, p in scripts if v > current]
            if pending and current:
                self._backup(conn, current)
            for version, path in pending:
                try:
                    conn.executescript(f"BEGIN IMMEDIATE;\n{path.read_text(encoding='utf8')}\n"
                                       f"INSERT INTO schema_version VALUES ({version}, '{now_kst()}');\nCOMMIT;")
                except sqlite3.Error:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                    raise
            return latest
        finally:
            conn.close()

    def _backup(self, conn, version):
        folder = self.data_dir / 'backups'
        folder.mkdir(exist_ok=True, mode=0o700)
        stamp = datetime.now(KST).strftime('%Y%m%d-%H%M%S')
        target = sqlite3.connect(folder / f'soc-before-v{version + 1}-{stamp}.db')
        try:
            conn.backup(target)
        finally:
            target.close()

    def schema_version(self):
        conn = self._connect()
        try:
            return conn.execute('SELECT COALESCE(MAX(version), 0) FROM schema_version').fetchone()[0]
        finally:
            conn.close()

    @contextmanager
    def _write(self):
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            yield conn
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    @contextmanager
    def _read(self):
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @staticmethod
    def _ticket(conn, ticket_id):
        row = conn.execute('SELECT * FROM tickets WHERE id=?', (ticket_id,)).fetchone()
        if row is None:
            raise TicketError(404, '없는 티켓입니다')
        return row

    @staticmethod
    def _log(conn, ticket_id, at, actor, action, from_value=None, to_value=None, note=None):
        conn.execute('INSERT INTO ticket_history (ticket_id, at, actor, action, from_value, to_value, note) VALUES (?,?,?,?,?,?,?)',
                     (ticket_id, at, actor, action, from_value, to_value, note))

    @staticmethod
    def _update(conn, ticket_id, at, **fields):
        names = ''.join(f'{name}=?, ' for name in fields)
        conn.execute(f'UPDATE tickets SET {names}updated_at=? WHERE id=?', (*fields.values(), at, ticket_id))

    def _attach(self, conn, ticket_id, at, actor, events):
        added = 0
        for event in events:
            cursor = conn.execute(_TICKET_EVENT_INSERT, dict(event, ticket_id=ticket_id, actor=actor, at=at))
            if cursor.rowcount:
                added += 1
                self._log(conn, ticket_id, at, actor, 'attach_event', to_value=event['event_key'], note=event['event_time'])
        return added

    def _attach_ai_scores(self, conn, ticket_id, at, actor, scores):
        """서버가 fiveeyes_ml에서 다시 읽은 점수 스냅숏(queries_ml.snapshot_score). 표는 추가 전용이고, 같은 근거는 한 번만."""
        for score in scores:
            cursor = conn.execute(_AI_SCORE_INSERT, dict(score, ticket_id=ticket_id, actor=actor, at=at))
            if cursor.rowcount:
                note = f"{ticket_labels.AI_LABEL.get(score['label'], score['label'])} · AI 위험도 {score['risk']}(참고용)"
                self._log(conn, ticket_id, at, actor, 'attach_ai_score', to_value=score['event_key'], note=note)

    def _mdr_other_ticket(self, conn, ticket_id, event_key):
        """같은 탐지가 다른 티켓에 이미 붙었으면 그 티켓 id, 아니면 None(교차 중복 경고용)."""
        row = conn.execute('SELECT ticket_id FROM ticket_events WHERE event_key=? AND ticket_id!=? LIMIT 1',
                           (event_key, ticket_id)).fetchone()
        return row['ticket_id'] if row else None

    def _attach_mdr_events(self, conn, ticket_id, at, actor, detections):
        """MDR 검증 탐지(snapshot_mdr_detection 결과)를 ticket_events에 저장. history는 네트워크와 구분된 action."""
        added = 0
        for det in detections:
            cursor = conn.execute(_TICKET_EVENT_INSERT, dict(det, ticket_id=ticket_id, actor=actor, at=at))
            if cursor.rowcount:
                added += 1
                detail = json.loads(det['detail_json'])
                parts = [ticket_labels.kst_text(det['event_time']), detail.get('hostname'), detail.get('detection_name')]
                note = ' · '.join(p for p in parts if p)
                self._log(conn, ticket_id, at, actor, 'attach_mdr_detection', to_value=det['event_key'], note=note)
        return added

    def _attach_mdr(self, conn, ticket_id, at, actor, alerts):
        for alert in alerts:
            conn.execute(
                'INSERT INTO ticket_mdr_alerts (ticket_id, detected_at, host_name, vendor_severity, detection_name, file_sha256, console_url, note, entered_by, entered_at)'
                ' VALUES (:ticket_id, :detected_at, :host_name, :vendor_severity, :detection_name, :file_sha256, :console_url, :note, :actor, :at)',
                dict(alert, ticket_id=ticket_id, actor=actor, at=at))
            self._log(conn, ticket_id, at, actor, 'attach_mdr', to_value=alert['detected_at'], note=f"{alert['host_name']} · {alert['detection_name']}")
        return len(alerts)

    def create_mdr(self, fields, alerts, actor):
        """An MDR ticket. No event_key and no Splunk: the analyst's console entries are the only detections.
        primary_src stays empty (there is no verified attacker address); the victim endpoint is kept as primary_dst."""
        at = now_kst()
        clean = [normalize_mdr_alert(a, at) for a in alerts]
        if not clean:
            raise TicketError(422, 'MDR 탐지를 1건 이상 입력하세요', 'no_mdr_alerts')
        severity = fields.get('severity') or mdr_ticket_severity(clean[0]['vendor_severity'])
        with self._write() as conn:
            day = at[:10].replace('-', '')
            number = conn.execute('INSERT INTO ticket_sequence VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET last_no=last_no+1 RETURNING last_no', (day,)).fetchone()[0]
            ticket_id = f'FE-{day}-{number:03d}'
            conn.execute(
                'INSERT INTO tickets (id, title, summary, severity, assignee, created_by, source, primary_src, primary_dst, recommendation, created_at, updated_at)'
                ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                (ticket_id, fields['title'], fields.get('summary', ''), severity, fields.get('assignee', ''), actor,
                 'mdr', None, clean[0]['host_name'], fields.get('recommendation'), at, at))
            self._log(conn, ticket_id, at, actor, 'create', to_value='new', note=fields['title'])
            self._attach_mdr(conn, ticket_id, at, actor, clean)
        return self.get(ticket_id)

    def add_mdr_alerts(self, ticket_id, alerts, actor):
        """Append MDR detections to any ticket, whatever its source. A closed ticket must be reopened first, as with evidence."""
        at = now_kst()
        clean = [normalize_mdr_alert(a, at) for a in alerts]
        if not clean:
            raise TicketError(422, 'MDR 탐지를 1건 이상 입력하세요', 'no_mdr_alerts')
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] == 'closed':
                raise TicketError(409, '종결된 티켓은 메모만 추가할 수 있습니다. 먼저 재개하세요', 'closed')
            self._attach_mdr(conn, ticket_id, at, actor, clean)
            self._update(conn, ticket_id, at)
        return self.get(ticket_id)

    def create_mdr_from_detections(self, fields, detections, actor):
        """Splunk에서 재조회·확인된 MDR 탐지(detections=snapshot dict 목록)로 새 MDR 티켓.
        MDR-1 규칙과 동일: source='mdr', 제목 '<단말> · <탐지명>', 심각도 vendor(informational→low).
        교차 중복(다른 티켓에 이미 있는 탐지)이면 저장하지 않고 경고."""
        at = now_kst()
        if not detections:
            raise TicketError(422, 'MDR 탐지를 1건 이상 넣으세요', 'no_mdr_detections')
        first = json.loads(detections[0]['detail_json'])
        label = mdr_detection_label(first.get('tactic'), first.get('technique'), first.get('detection_name'))
        title = fields.get('title') or mdr_title_default(first.get('hostname'), label)
        severity = fields.get('severity') or mdr_ticket_severity(_vendor_severity_of(first))
        with self._write() as conn:
            for det in detections:
                other = self._mdr_other_ticket(conn, '', det['event_key'])
                if other:
                    raise TicketError(409, f'이 탐지는 이미 티켓 {other}에 있습니다', 'on_other_ticket', extra=dict(ticket_id=other))
            day = at[:10].replace('-', '')
            number = conn.execute('INSERT INTO ticket_sequence VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET last_no=last_no+1 RETURNING last_no', (day,)).fetchone()[0]
            ticket_id = f'FE-{day}-{number:03d}'
            conn.execute(
                'INSERT INTO tickets (id, title, summary, severity, assignee, created_by, source, primary_src, primary_dst, recommendation, created_at, updated_at)'
                ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                (ticket_id, title, fields.get('summary', ''), severity, fields.get('assignee', ''), actor,
                 'mdr', None, first.get('hostname'), fields.get('recommendation'), at, at))
            self._log(conn, ticket_id, at, actor, 'create', to_value='new', note=title)
            self._attach_mdr_events(conn, ticket_id, at, actor, detections)
        return self.get(ticket_id)

    def attach_mdr_detections(self, ticket_id, detections, actor):
        """재조회·확인된 MDR 탐지를 기존 티켓의 ticket_events에 추가. 근거 추가 규칙 동일:
        종결 티켓 거부(먼저 재개), 다른 티켓에 이미 있으면 경고+링크, 같은 티켓 중복은 already_attached."""
        at = now_kst()
        if not detections:
            raise TicketError(422, 'MDR 탐지를 1건 이상 넣으세요', 'no_mdr_detections')
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] == 'closed':
                raise TicketError(409, '종결된 티켓은 메모만 추가할 수 있습니다. 먼저 재개하세요', 'closed')
            for det in detections:
                other = self._mdr_other_ticket(conn, ticket_id, det['event_key'])
                if other:
                    raise TicketError(409, f'이 탐지는 이미 티켓 {other}에 있습니다', 'on_other_ticket', extra=dict(ticket_id=other))
            if not self._attach_mdr_events(conn, ticket_id, at, actor, detections):
                raise TicketError(409, '이미 이 티켓에 있는 단말 탐지입니다', 'already_attached')
            self._update(conn, ticket_id, at)
        return self.get(ticket_id)

    def tickets_for_mdr_keys(self, detection_keys):
        """D8: the tickets each endpoint detection is already on, {detection_key: [{id, status, title}]}, one query.
        Any ticket and any status: the server refuses the same detection on a second ticket (on_other_ticket) either way."""
        keys = list(dict.fromkeys(k for k in detection_keys if k))
        if not keys:
            return {}
        marks = ','.join('?' * len(keys))
        with self._read() as conn:
            rows = conn.execute(
                f'SELECT e.event_key, t.id, t.status, t.title FROM ticket_events e JOIN tickets t ON t.id=e.ticket_id'
                f' WHERE e.event_key IN ({marks}) ORDER BY t.created_at, t.id', [MDR_KEY_PREFIX + k for k in keys]).fetchall()
        found = {}
        for row in rows:
            found.setdefault(row['event_key'][len(MDR_KEY_PREFIX):], []).append(dict(id=row['id'], status=row['status'], title=row['title']))
        return found

    def similar_mdr_tickets(self, detection, days):
        """D8: MDR tickets made from another verified detection (ticket_events, source 'mdr') of the same host and the same
        console-style detection name, whose detection time is at most `days` before this one's or later. Any status.
        Analyst-entered detections (ticket_mdr_alerts, the MDR-1 path) are not compared. detection is a snapshot_mdr_detection."""
        detail = json.loads(detection['detail_json'])
        want = mdr_similar_key(detail.get('hostname'), mdr_detection_label(detail.get('tactic'), detail.get('technique'), detail.get('detection_name')))
        since = (datetime.fromisoformat(detection['event_time']) - timedelta(days=days)).isoformat(timespec='seconds')
        with self._read() as conn:
            rows = conn.execute(
                'SELECT e.ticket_id, e.event_time, e.detail_json, t.status, t.title, t.updated_at FROM ticket_events e'
                ' JOIN tickets t ON t.id=e.ticket_id WHERE e.event_index=? AND t.source=? AND e.event_time>=? AND e.event_key!=?',
                (MDR_EVENT_INDEX, 'mdr', since, detection['event_key'])).fetchall()
        tickets = {}
        for row in rows:
            other = json.loads(row['detail_json'] or '{}')
            if mdr_similar_key(other.get('hostname'), mdr_detection_label(other.get('tactic'), other.get('technique'), other.get('detection_name'))) != want:
                continue
            item = tickets.setdefault(row['ticket_id'], dict(id=row['ticket_id'], status=row['status'], title=row['title'],
                                                             updated_at=row['updated_at'], detections=0, last_detection_time=row['event_time']))
            item['detections'] += 1
            item['last_detection_time'] = max(item['last_detection_time'], row['event_time'])
        ranked = sorted(tickets.values(), key=lambda t: (t['last_detection_time'], t['id']), reverse=True)
        return ranked[:MDR_SIMILAR_MAX]

    def create(self, fields, events, actor, ai_scores=None):
        """ai_scores가 있으면 AI 미탐 의심 티켓: origin·점수 스냅숏·기록이 티켓과 같은 트랜잭션이다(K1).
        미탐 의심(경보 없는 출발지) 점수가 하나도 없으면 번호를 쓰기 전에 거절한다(K2)."""
        if ai_scores is not None and not any(score['label'] == AI_UNPAIRED for score in ai_scores):
            raise TicketError(409, '미탐 의심(경보 없는 출발지) 기록이 없습니다. 화면을 새로 고친 뒤 다시 확인하세요', 'ai_not_found')
        at = now_kst()
        with self._write() as conn:
            day = at[:10].replace('-', '')
            number = conn.execute('INSERT INTO ticket_sequence VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET last_no=last_no+1 RETURNING last_no', (day,)).fetchone()[0]
            ticket_id = f'FE-{day}-{number:03d}'
            conn.execute(
                'INSERT INTO tickets (id, title, summary, severity, assignee, created_by, primary_src, primary_dst, attacker_label, recommendation, created_at, updated_at)'
                ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                (ticket_id, fields['title'], fields.get('summary', ''), fields['severity'], fields.get('assignee', ''), actor,
                 fields.get('primary_src'), fields.get('primary_dst'), fields.get('attacker_label'), fields.get('recommendation'), at, at))
            self._log(conn, ticket_id, at, actor, 'create', to_value='new', note=fields['title'])
            self._attach(conn, ticket_id, at, actor, events)
            if ai_scores is not None:
                conn.execute('UPDATE tickets SET origin=? WHERE id=?', (AI_ORIGIN, ticket_id))
                self._attach_ai_scores(conn, ticket_id, at, actor, ai_scores)
        return self.get(ticket_id)

    def get(self, ticket_id):
        with self._read() as conn:
            ticket = dict(self._ticket(conn, ticket_id))
            all_events = [dict(r) for r in conn.execute('SELECT * FROM ticket_events WHERE ticket_id=? ORDER BY event_time DESC, id', (ticket_id,))]
            mdr_alerts = [dict(r) for r in conn.execute('SELECT * FROM ticket_mdr_alerts WHERE ticket_id=? ORDER BY detected_at, id', (ticket_id,))]
            history = [dict(r) for r in conn.execute('SELECT * FROM ticket_history WHERE ticket_id=? ORDER BY id', (ticket_id,))]
            requests = [dict(r) for r in conn.execute('SELECT * FROM response_requests WHERE ticket_id=? ORDER BY id', (ticket_id,))]
            ai = ticket.get('origin') == AI_ORIGIN
            ai_scores = [dict(r) for r in conn.execute('SELECT * FROM ticket_ai_scores WHERE ticket_id=? ORDER BY id', (ticket_id,))] if ai else None
        _public(ticket)
        # ticket_events를 여기서 한 번만 가른다: 네트워크 근거(events)와 MDR 검증 탐지(mdr_detections).
        # 판별은 is_mdr_event(event_index 단일 기준). 이후 어느 소비자도 다시 거르지 않는다.
        events, mdr_detections = [], []
        for event in all_events:
            event['detail'] = json.loads(event.pop('detail_json'))
            mdr = is_mdr_event(event)
            event['index'] = event.pop('event_index')
            (mdr_detections if mdr else events).append(event)
        by_key = {event['event_key']: event for event in events}
        ticket.update(soc_close(ticket, history))
        # Same count as _memos_this_cycle, so the screen can say why 이관·종결 is off before the server refuses it.
        last_reopen = max((h['id'] for h in history if h['action'] == 'reopen'), default=0)
        ticket['memos_this_cycle'] = sum(1 for h in history if h['action'] == 'comment' and h['id'] > last_reopen)
        for entry in history:
            entry['text'] = ticket_labels.history_text(entry, by_key)
        detail = dict(ticket=ticket, events=events, mdr_detections=mdr_detections, mdr_alerts=mdr_alerts, history=history, response_requests=requests,
                      escalation=escalation_state(ticket, now_kst(), self.wait_minutes))
        if ai:
            for score in ai_scores:
                score['evidence'] = json.loads(score.pop('evidence_json'))
            detail['ai_scores'] = ai_scores  # 저장한 스냅숏만(다시 조회하지 않음). 화면·보고서에 '참고용'
        return detail

    def ai_candidates(self, kind, limit=AI_CANDIDATE_MAX):
        """E4: 판정한 AI 미탐 의심 티켓의 점수 스냅숏, 최근에 바뀐 티켓부터. 따로 저장하지 않으므로 판정을 바꾸면
        다음 조회부터 바로 옮겨 간다(K4). DB만 읽는다. 원본 로그(ticket_events.raw_excerpt)는 싣지 않는다."""
        verdicts = AI_CANDIDATE_VERDICTS[kind]
        marks = ','.join('?' * len(verdicts))
        with self._read() as conn:
            rows = [dict(r) for r in conn.execute(
                'SELECT s.*, t.title, t.status, t.verdict, t.assignee, t.updated_at FROM ticket_ai_scores s JOIN tickets t ON t.id=s.ticket_id'
                f' WHERE t.origin=? AND t.verdict IN ({marks}) ORDER BY t.updated_at DESC, t.id DESC, s.id LIMIT ?',
                (AI_ORIGIN, *verdicts, limit + 1))]
        for row in rows:
            row['evidence'] = json.loads(row.pop('evidence_json'))
        return dict(rows=rows[:limit], has_more=len(rows) > limit)

    def ai_pending_count(self):
        """Dashboard AI 의심 요청 칸의 '판정 대기'(2026-12-04): 판정 전(pending)인 AI 미탐 의심 티켓 수. 기간과 무관하고 DB만 읽는다."""
        with self._read() as conn:
            return conn.execute("SELECT COUNT(*) FROM tickets WHERE origin=? AND verdict='pending'", (AI_ORIGIN,)).fetchone()[0]

    def escalations(self):
        """Open escalations and those closed in the last few days, oldest first in each group."""
        now = now_kst()
        cutoff = (datetime.fromisoformat(now) - timedelta(days=RECENT_CLOSED_DAYS)).isoformat(timespec='seconds')
        with self._read() as conn:
            tickets = [dict(r) for r in conn.execute(
                "SELECT * FROM tickets WHERE escalated_at IS NOT NULL AND (status='escalated' OR (status='closed' AND closed_at>=?)) ORDER BY escalated_at", (cutoff,))]
            counts = {r['ticket_id']: r for r in conn.execute(
                "SELECT ticket_id, COUNT(*) AS total, SUM(status='requested') AS open FROM response_requests GROUP BY ticket_id")}
        rows = []
        for ticket in tickets:
            count = counts.get(ticket['id'])
            rows.append(dict(id=ticket['id'], title=ticket['title'], severity=ticket['severity'], status=ticket['status'], assignee=ticket['assignee'],
                             cert_ack_by=ticket['cert_ack_by'], cert_ack_at=ticket['cert_ack_at'], cert_reply_at=ticket['cert_reply_at'], closed_at=ticket['closed_at'],
                             requests_total=count['total'] if count else 0, requests_open=count['open'] if count else 0,
                             **escalation_state(ticket, now, self.wait_minutes)))
        waiting = [r for r in rows if r['waiting_reply']]
        return dict(rows=rows, stages=list(ESCALATION_STAGES), wait_minutes=self.wait_minutes, recent_closed_days=RECENT_CLOSED_DAYS,
                    summary=dict(waiting_reply=len(waiting), ack_wait=sum(r['stage'] == 'ack_wait' for r in rows), overdue=sum(r['overdue'] for r in rows),
                                 oldest_waiting_seconds=max((r['elapsed_seconds'] for r in waiting), default=None)))

    def list(self, status=None, severity=None, verdict=None, assignee=None, q='', since=None, until=None, limit=50, offset=0, source=None, soc_kind=None):
        tests, values = [], []
        for column, value in (('status', status), ('severity', severity), ('verdict', verdict), ('assignee', assignee), ('source', source)):
            if value:
                tests.append(f'{column}=?')
                values.append(value)
        if q:
            like = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            tests.append("(id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' OR primary_src LIKE ? ESCAPE '\\')")
            values += [like] * 4
        # Stored times share one offset and format, so they compare correctly as text.
        if since:
            tests.append('created_at>=?')
            values.append(since)
        if until:
            tests.append('created_at<=?')
            values.append(until)
        where = ' WHERE ' + ' AND '.join(tests) if tests else ''
        def add_soc(conn, rows):
            ids = [r['id'] for r in rows]
            hist = _history_for(conn, ids)
            open_reqs = _open_requests_for(conn, ids)  # P6-8 T-9: 대응 요청 대기 보조 표시용
            for r in rows:
                _public(r)
                r.update(soc_close(r, hist.get(r['id'], [])))
                r['open_response_requests'] = open_reqs.get(r['id'], 0)
        with self._read() as conn:
            if soc_kind:
                # soc_close_kind depends on reopen-aware history, so it cannot be a SQL filter: classify the whole match
                # set, then paginate. The non-soc_kind path's SQL is unchanged, so status/severity/etc. filters are too.
                matched = [dict(r) for r in conn.execute(f'SELECT * FROM tickets{where} ORDER BY updated_at DESC, id DESC', values)]
                add_soc(conn, matched)
                matched = [r for r in matched if r['soc_close_kind'] == soc_kind]
                total, rows = len(matched), matched[offset:offset + limit]
            else:
                total = conn.execute(f'SELECT COUNT(*) FROM tickets{where}', values).fetchone()[0]
                rows = [dict(r) for r in conn.execute(f'SELECT * FROM tickets{where} ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?', (*values, limit, offset))]
                add_soc(conn, rows)
        return dict(rows=rows, total=total, offset=offset, has_more=offset + len(rows) < total)

    def stats(self):
        # 관제 종결(soc_close) is the single definition for every count here: "열린"=SOC-open (escalated is NOT open),
        # 평균 처리 시간=mean SOC-close duration, 종결 수=SOC-closed. by_status stays raw for the list's status tabs.
        with self._read() as conn:
            tickets = [dict(r) for r in conn.execute('SELECT * FROM tickets')]
            hist = _history_for(conn, [t['id'] for t in tickets])
            waiting = conn.execute("SELECT COUNT(*) FROM tickets WHERE status='escalated' AND cert_reply IS NULL").fetchone()[0]
        by_status = {status: 0 for status in STATUSES}
        open_severity = {severity: 0 for severity in SEVERITIES}
        soc_by_kind = {'escalated': 0, 'closed': 0}  # 관제 종결 구분별 건수 (CERT 이관 / 이관 없이 종결) — 목록 탭 숫자용
        durations, open_total, closed_total = [], 0, 0
        for t in tickets:
            by_status[t['status']] = by_status.get(t['status'], 0) + 1
            soc = soc_close(t, hist.get(t['id'], []))
            if soc['soc_open']:
                open_total += 1
                open_severity[t['severity']] = open_severity.get(t['severity'], 0) + 1
            else:
                closed_total += 1
                soc_by_kind[soc['soc_close_kind']] += 1
                durations.append(soc['soc_duration_sec'])
        return dict(by_status=by_status, open_total=open_total, open_by_severity=open_severity,
                    open_critical_high=open_severity['critical'] + open_severity['high'], closed_total=closed_total, soc_by_kind=soc_by_kind,
                    avg_close_seconds=round(sum(durations) / len(durations)) if durations else None, escalations_waiting=waiting)

    def day_records(self, until):
        """Read only: every ticket created before until (KST ISO text) with its whole history, oldest entry first.
        The daily report replays the history to get each ticket as it stood at a moment; later field changes are undone."""
        with self._read() as conn:
            tickets = [dict(r) for r in conn.execute('SELECT * FROM tickets WHERE created_at<? ORDER BY created_at, id', (until,))]
            history = [dict(r) for r in conn.execute(
                'SELECT h.* FROM ticket_history h JOIN tickets t ON t.id=h.ticket_id WHERE t.created_at<? ORDER BY h.id', (until,))]
        return dict(tickets=tickets, history=history)

    def patch(self, ticket_id, changes, actor):
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] == 'closed':
                raise TicketError(409, '종결된 티켓은 메모만 추가할 수 있습니다. 먼저 재개하세요', 'closed')
            changed = {k: v for k, v in changes.items() if k in PATCH_FIELDS and v != ticket[k]}
            if any(k in changed for k in ANALYSIS_FIELDS):
                _require_started(ticket, '판정·공격 결과·권고 조치를 입력할 수 있습니다')
            if 'verdict' in changed and ticket['status'] == 'escalated':
                raise TicketError(409, 'CERT 이관 중에는 판정을 바꿀 수 없습니다', 'verdict_locked')
            changed = _with_attack_rule(ticket, changes, changed)
            if changed:
                self._update(conn, ticket_id, at, **changed)
                for name, value in changed.items():
                    self._log(conn, ticket_id, at, actor, 'field', ticket[name], value, name)
        return self.get(ticket_id)

    def set_status(self, ticket_id, target, note, actor):
        """Only the step without its own rules. The others go through their own call, which checks what they need."""
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            _require_transition(ticket['status'], target)
            if target != 'investigating' or ticket['status'] != 'new':
                raise TicketError(409, f"'{STATUS_LABELS[target]}' 상태는 전용 동작(대응 요청, 이관, 종결, 재개)으로만 바꿀 수 있습니다", 'use_dedicated_action')
            # D5: analysis starts with an assignee from the roster, as saved (the screen saves the basic panel first).
            self._require_assignee(ticket['assignee'], '담당을 명단에서 고르고 저장한 뒤 분석을 시작할 수 있습니다',
                                   "담당 '{name}'은(는) 명단에 없습니다. 명단에서 다시 고르고 저장한 뒤 분석을 시작하세요")
            self._update(conn, ticket_id, at, status=target)
            self._log(conn, ticket_id, at, actor, 'status', ticket['status'], target, note or None)
        return self.get(ticket_id)

    def comment(self, ticket_id, text, actor):
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            _require_started(ticket, '메모를 남길 수 있습니다')
            # Decision D6: the same text as the ticket's last memo is refused whatever the time between them.
            last = conn.execute("SELECT note FROM ticket_history WHERE ticket_id=? AND action='comment' ORDER BY id DESC LIMIT 1", (ticket_id,)).fetchone()
            if last and (last['note'] or '').strip() == (text or '').strip():
                raise TicketError(409, '직전 메모와 같은 내용입니다', 'duplicate_comment')
            self._update(conn, ticket_id, at)
            self._log(conn, ticket_id, at, actor, 'comment', note=text)
        return self.get(ticket_id)

    def attach(self, ticket_id, events, actor, ai_scores=None):
        """ai_scores는 AI 미탐 의심 티켓에만 붙는다(다른 티켓이면 무시). 근거 추가 규칙은 그대로다."""
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] == 'closed':
                raise TicketError(409, '종결된 티켓은 메모만 추가할 수 있습니다. 먼저 재개하세요', 'closed')
            if not self._attach(conn, ticket_id, at, actor, events):
                raise TicketError(409, '이미 이 티켓에 있는 근거입니다', 'already_attached')
            if ai_scores and dict(ticket).get('origin') == AI_ORIGIN:
                self._attach_ai_scores(conn, ticket_id, at, actor, ai_scores)
            self._update(conn, ticket_id, at)
        return self.get(ticket_id)

    def add_response_request(self, ticket_id, kind, target, reason, confirm_internal, actor):
        address, internal = normalize_block_target(target, confirm_internal)
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] not in ('investigating', 'response_requested', 'escalated'):
                raise TicketError(409, f"'{STATUS_LABELS[ticket['status']]}' 상태에서는 대응을 요청할 수 없습니다", 'invalid_transition')
            # E5 (2026-11-24): AI 미탐 의심 티켓의 차단 요청은 정탐 판정 뒤에만. 화면도 같은 조건으로 폼을 끈다.
            if dict(ticket).get('origin') == AI_ORIGIN and ticket['verdict'] != 'true_positive':
                raise TicketError(409, 'AI 미탐 의심 티켓은 정탐 판정 뒤에 차단을 요청할 수 있습니다', 'ai_verdict_required')
            cursor = conn.execute('INSERT INTO response_requests (ticket_id, type, target, reason, requested_by, requested_at) VALUES (?,?,?,?,?,?)',
                                  (ticket_id, kind, address, reason, actor, at))
            self._log(conn, ticket_id, at, actor, 'response_request', to_value=address,
                      note=f'#{cursor.lastrowid} {reason}' + (' [내부 주소 재확인]' if internal else ''))
            self._update(conn, ticket_id, at)
            if ticket['status'] == 'investigating':
                self._update(conn, ticket_id, at, status='response_requested')
                self._log(conn, ticket_id, at, actor, 'status', 'investigating', 'response_requested', '대응 요청 등록')
        return self.get(ticket_id)

    def update_response_request(self, request_id, status, note, actor):
        at = now_kst()
        with self._write() as conn:
            request = conn.execute('SELECT * FROM response_requests WHERE id=?', (request_id,)).fetchone()
            if request is None:
                raise TicketError(404, '없는 대응 요청입니다')
            if request['status'] != 'requested':
                raise TicketError(409, '이미 처리 결과가 기록된 요청입니다', 'already_handled')
            conn.execute('UPDATE response_requests SET status=?, handled_by=?, handled_at=?, note=? WHERE id=?', (status, actor, at, note or None, request_id))
            self._log(conn, request['ticket_id'], at, actor, 'response_update', 'requested', status, f"#{request_id} {request['target']}" + (f' {note}' if note else ''))
            self._update(conn, request['ticket_id'], at)
        return self.get(request['ticket_id'])

    def escalate(self, ticket_id, reason, actor):
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            _require_transition(ticket['status'], 'escalated')
            if ticket['verdict'] != 'true_positive':
                raise TicketError(409, '정탐으로 판정한 티켓만 이관할 수 있습니다', 'verdict_required')
            # The CERT report carries these two as saved (decision D3).
            if ticket['attack_success'] == 'unknown':
                raise TicketError(409, "공격 결과('모름' 제외)를 저장한 뒤 이관할 수 있습니다", 'attack_result_required')
            if not (ticket['recommendation'] or '').strip():
                raise TicketError(409, '권고 조치를 저장한 뒤 이관할 수 있습니다', 'recommendation_required')
            _require_memo(conn, ticket_id, '이관')
            text = _need_text(reason, '이관 사유를 입력하세요')
            # A new escalation starts over; what an earlier one received stays in the history.
            self._update(conn, ticket_id, at, status='escalated', escalation_reason=text, escalated_at=at,
                         cert_ack_by=None, cert_ack_at=None, cert_ack_note=None, cert_reply=None, cert_reply_at=None)
            self._log(conn, ticket_id, at, actor, 'escalate', ticket['status'], 'escalated', text)
        return self.get(ticket_id)

    def record_cert_reply(self, ticket_id, text, actor):
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] != 'escalated':
                raise TicketError(409, 'CERT 회신은 이관 상태에서만 기록할 수 있습니다', 'invalid_transition')
            # The wait ended with the first answer; a corrected reply does not restart it.
            self._update(conn, ticket_id, at, cert_reply=text, cert_reply_at=ticket['cert_reply_at'] or at)
            self._log(conn, ticket_id, at, actor, 'cert_reply', ticket['cert_reply'], text)
        return self.get(ticket_id)

    def record_cert_ack(self, ticket_id, received_by, received_at, note, actor):
        """Optional record that CERT took the case. A step inside 'escalated', not a status of its own."""
        at = now_kst()
        when = received_at or at
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] != 'escalated':
                raise TicketError(409, 'CERT 접수 확인은 이관 상태에서만 기록할 수 있습니다', 'invalid_transition')
            if _seconds(ticket['escalated_at'], when) < 0:
                raise TicketError(409, '접수 시각은 이관 시각보다 앞설 수 없습니다', 'invalid_ack_time')
            if _seconds(at, when) > ACK_FUTURE_MARGIN_SECONDS:
                raise TicketError(409, '접수 시각이 현재보다 뒤입니다', 'invalid_ack_time')
            self._update(conn, ticket_id, at, cert_ack_by=received_by, cert_ack_at=when, cert_ack_note=note or None)
            self._log(conn, ticket_id, at, actor, 'cert_ack', ticket['cert_ack_by'], received_by,
                      ticket_labels.kst_text(when) + (f' · {note}' if note else ''))
        return self.get(ticket_id)

    def close(self, ticket_id, reason, actor):
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            _require_transition(ticket['status'], 'closed')
            if ticket['verdict'] == 'pending':
                raise TicketError(409, '판정 없이 종결할 수 없습니다', 'verdict_required')
            _require_memo(conn, ticket_id, '종결')
            text = _need_text(reason, '종결 사유를 입력하세요')
            open_requests = conn.execute("SELECT COUNT(*) FROM response_requests WHERE ticket_id=? AND status='requested'", (ticket_id,)).fetchone()[0]
            if open_requests:
                raise TicketError(409, f'처리 결과가 없는 차단 요청이 {open_requests}건 있습니다. 완료 또는 거절을 먼저 기록하세요', 'open_response_requests')
            self._update(conn, ticket_id, at, status='closed', close_reason=text, closed_at=at)
            self._log(conn, ticket_id, at, actor, 'close', ticket['status'], 'closed', text)
        return self.get(ticket_id)

    def reopen(self, ticket_id, reason, actor, assignee=None):
        """D5: a reopened ticket goes straight back to analysis, so one without an assignee gets one from the roster here
        (a closed ticket takes no field change). One with an assignee keeps it, whether or not that name is on the roster."""
        at = now_kst()
        with self._write() as conn:
            ticket = self._ticket(conn, ticket_id)
            if ticket['status'] != 'closed':
                raise TicketError(409, '종결된 티켓만 재개할 수 있습니다', 'invalid_transition')
            text = _need_text(reason, '재개 사유를 입력하세요')
            stored, given = (ticket['assignee'] or '').strip(), (assignee or '').strip()
            changes = {}
            if not stored:
                changes['assignee'] = self._require_assignee(given, '담당이 비어 있는 티켓입니다. 담당을 명단에서 고른 뒤 재개할 수 있습니다',
                                                             "담당 '{name}'은(는) 명단에 없습니다. 명단에서 다시 고른 뒤 재개하세요")
            elif given and given != stored:
                raise TicketError(409, '재개할 때는 기존 담당을 유지합니다. 담당 변경은 재개 뒤 기본 정보에서 저장하세요', 'assignee_kept')
            self._update(conn, ticket_id, at, status='investigating', close_reason=None, closed_at=None, **changes)
            self._log(conn, ticket_id, at, actor, 'reopen', 'closed', 'investigating', text)
            if changes:
                self._log(conn, ticket_id, at, actor, 'field', ticket['assignee'], changes['assignee'], 'assignee')
        return self.get(ticket_id)

    def record_report_export(self, ticket_id, export_format, actor):
        """Called after the file exists, so a failed export leaves no record. Changes no ticket field: updated_at stays."""
        with self._write() as conn:
            self._ticket(conn, ticket_id)
            self._log(conn, ticket_id, now_kst(), actor, 'report_export', to_value=export_format)
