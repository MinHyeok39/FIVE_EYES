// Every ticket state color lives here.
export const STATUSES = {
  new: {label: '접수', color: '#38BDF8'},
  investigating: {label: '분석 중', color: '#22D3EE'},
  response_requested: {label: '대응 요청', color: '#E2A23B'},
  escalated: {label: 'CERT 이관', color: '#E879F9'},
  closed: {label: '종결', color: '#64748B'},
};
export const STAGES = ['new', 'investigating', 'response_requested', 'escalated', 'closed'];
export const SEVERITIES = {
  critical: {label: 'Critical', color: '#F43F5E'},
  high: {label: 'High', color: '#E07B39'},
  medium: {label: 'Medium', color: '#FACC15'},
  low: {label: 'Low', color: '#64748B'},
};
export const VERDICTS = {
  pending: {label: '확인 중', color: '#94A3B8'},
  true_positive: {label: '정탐', color: '#F43F5E'},
  false_positive: {label: '오탐', color: '#94A3B8'},
  benign: {label: '정상 행위', color: '#22D3EE'},
};
export const ATTACK_RESULTS = {
  unknown: {label: '미확인', color: '#94A3B8'},
  blocked: {label: '차단됨', color: '#22D3EE'},
  attempted: {label: '시도만', color: '#E2A23B'},
  succeeded: {label: '성공', color: '#F43F5E'},
  not_applicable: {label: '해당 없음', color: '#64748B'},
};
// 오탐·정상 행위 판정에는 공격 결과가 없다: '해당 없음'으로 고정하고, 다른 판정에서는 '해당 없음'을 고를 수 없다(서버도 409로 같은 규칙).
export const NO_ATTACK_VERDICTS = ['false_positive', 'benign'];
export const ATTACK_NOT_APPLICABLE = 'not_applicable';
export const ATTACK_FIXED_NOTE = "오탐·정상 행위 판정의 공격 결과는 '해당 없음'으로 고정됩니다.";
export const ATTACK_RESELECT_NOTE = '판정이 바뀌었습니다 — 공격 결과를 다시 고르세요.';

/** 판정에 맞는 공격 결과. 오탐·정상 행위면 '해당 없음', 그 밖의 판정에서 '해당 없음'이면 ''(다시 골라야 함), 아니면 그대로. */
export function attackForVerdict(verdict, attack) {
  if (NO_ATTACK_VERDICTS.includes(verdict)) return ATTACK_NOT_APPLICABLE;
  return attack === ATTACK_NOT_APPLICABLE ? '' : attack;
}

/** 판정에서 고를 수 있는 공격 결과 [값, 라벨]: 오탐·정상 행위는 '해당 없음' 하나, 그 밖은 '해당 없음'을 뺀 것. */
export function attackOptions(verdict) {
  const fixed = NO_ATTACK_VERDICTS.includes(verdict);
  return Object.entries(ATTACK_RESULTS).filter(([k]) => (k === ATTACK_NOT_APPLICABLE) === fixed).map(([k, v]) => [k, v.label]);
}
export const REQUEST_STATUSES = {
  requested: {label: '처리 대기', color: '#E2A23B'},
  done: {label: '완료', color: '#22D3EE'},
  rejected: {label: '거절', color: '#94A3B8'},
};
export const HISTORY_ACTIONS = {
  create: '생성', status: '상태 변경', field: '항목 변경', comment: '메모', attach_event: '근거 추가', attach_mdr: '단말 탐지 추가', attach_mdr_detection: '단말 탐지 추가(시스템 확인)', response_request: '차단 요청',
  response_update: '차단 요청 처리', escalate: 'CERT 이관', cert_ack: 'CERT 접수 확인', cert_reply: 'CERT 회신', close: '종결', reopen: '재개', report_export: '보고서 내보내기',
};
export const MAX_EVENTS = 50;
export const REPORT_FORMATS = [
  {id: 'md', label: 'Markdown (.md)', failure: 'Markdown 생성 실패 — 다시 시도해 주세요'},
  {id: 'pdf', label: 'PDF (.pdf)', failure: 'PDF 생성 실패 — Markdown으로 받아 주세요'},
];
export const reportUrl = (id, format) => `/api/tickets/${id}/report?format=${format}`;
// 티켓 보고서 이름(12/5 팀장 지시, 서버 ticket_report.REPORT_TITLE과 같다): 버튼·안내 문구와 내려받는 파일 이름('{티켓}-침해사고보고서.md').
export const REPORT_TITLE = '침해사고 보고서';
export const reportName = (id, format) => `${id}-${REPORT_TITLE.replaceAll(' ', '')}.${format}`;
/** Arrow keys wrap around the menu. */
export const nextMenuIndex = (current, step, length) => (current + step + length) % length;
/** What a key does in a report menu: {close}, {open}, {focus: index}, or null when the menu leaves it alone.
 * Escape on a closed menu is left to what holds it, such as a dialog that closes. */
export function menuKey(key, open, current, length) {
  if (key === 'Escape') return open ? {close: true} : null;
  if (key !== 'ArrowDown' && key !== 'ArrowUp') return null;
  if (!open) return {open: true};
  return {focus: nextMenuIndex(current, key === 'ArrowDown' ? 1 : -1, length)};
}

export const ticketHref = (id, search = '') => `/console/tickets/${id}${search}`;
export const kstText = iso => (iso ? iso.slice(0, 19).replace('T', ' ') : '—');

export const ESCALATION_STAGES = {
  ack_wait: {label: '접수 대기', color: '#E2A23B'},
  acked: {label: '접수 확인됨', color: '#22D3EE'},
  replied: {label: '회신 수신', color: '#E879F9'},
  closed: {label: '종결', color: '#64748B'},
};

/** Whole minutes while waiting: seconds would change on every look and mean nothing here. */
export function elapsedText(seconds) {
  if (seconds == null) return '—';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}분`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}시간 ${minutes % 60}분`;
  return `${Math.floor(hours / 24)}일 ${hours % 24}시간`;
}

// The reply API stores the moment it was recorded, which is not when the mail arrived.
export const REPLY_TIME_LABEL = '회신 기록 시각';

/** Which escalation card a ticket shows. A reopened ticket can escalate again, so it gets the card with the button. */
export function certCardMode(ticket) {
  if (ticket.status === 'escalated' || (ticket.status === 'closed' && ticket.escalated_at)) return 'after';
  return ticket.status === 'closed' ? 'closed_without_escalation' : 'before';
}

export function certGuide(ticket) {
  if (ticket.status === 'new') return '먼저 분석을 시작하세요';
  return ticket.verdict === 'true_positive' ? '이관 사유를 적고 CERT로 넘깁니다' : '정탐 판정 후 이관할 수 있습니다';
}

export function certBadge(escalation) {
  const stage = ESCALATION_STAGES[escalation.stage];
  return {
    text: escalation.stage === 'ack_wait' ? `${stage.label} · ${elapsedText(escalation.elapsed_seconds)}` : stage.label,
    color: escalation.overdue ? 'var(--danger)' : stage.color,
  };
}

/** Nothing under the stage while within the limit: the card's badge already says how long it has been. */
export function stageNote(escalation) {
  return escalation?.overdue ? `기준 ${escalation.wait_minutes}분 초과` : '';
}

/** Hours and minutes, with the date only when it differs from the day of the escalation. */
function stepTime(at, base) {
  return at.slice(0, 10) === base.slice(0, 10) ? at.slice(11, 16) : `${at.slice(5, 10)} ${at.slice(11, 16)}`;
}

export function certProgress(ticket) {
  const {escalated_at: base, cert_ack_at: acked, cert_ack_by: by, cert_reply_at: replied} = ticket;
  const step = (key, label, doneLabel, at, person = '') => (at
    ? {key, done: true, label: doneLabel, time: stepTime(at, base), title: kstText(at), by: person}
    : {key, done: false, label, time: '', title: '', by: ''});
  return [step('escalated', '이관', '이관', base), step('acked', '접수 확인', '접수 확인', acked, by), step('replied', '회신', REPLY_TIME_LABEL, replied)];
}

export function recordHref(id, search = '') {
  const params = new URLSearchParams(search);
  params.set('ticket', id);
  params.set('record', '1');
  return `/console/escalations?${params}`;
}

/** The CERT 이관 현황 screen with one ticket's row highlighted (no response-record panel opened). */
export function escalationsHref(id, search = '') {
  const params = new URLSearchParams(search);
  params.set('ticket', id);
  return `/console/escalations?${params}`;
}

/** The final 이관·종결 stage text in the ticket detail: result · time · 소요. Empty while still SOC-open. */
export function socCloseStageText(ticket) {
  if (!ticket.soc_close_kind) return '';
  const label = ticket.soc_close_kind === 'escalated' ? 'CERT 이관' : '종결';
  const at = ticket.soc_closed_at ? ticket.soc_closed_at.slice(5, 19).replace('T', ' ') : '';
  return `${label} · ${at} · 소요 ${socDuration(ticket.soc_duration_sec)}`;
}

/** What datetime-local shows, in KST whatever the browser's zone. */
export const kstInputValue = (now = new Date()) => new Date(now.getTime() + 9 * 3600000).toISOString().slice(0, 16);

/** CERT 이관 현황의 접수 확인·회신 칸에 기록이 없을 때: 완료(종결)된 행은 더 기다리는 것이 아니므로 '기록 없음', 그 밖에는 '대기'. */
export const certMissingText = stage => (stage === 'closed' ? '기록 없음' : '대기');

export const RESPONSE_KINDS = {
  ack: {label: '접수 확인', path: '/cert-ack', toast: '접수 확인 기록', recordedField: 'cert_ack_at', maxLength: 2000},
  reply: {label: '회신', path: '/cert-reply', toast: '회신 기록', recordedField: 'cert_reply_at', maxLength: 4000},
};

export function newResponseDraft(row, now) {
  return {ticketId: row.id, kind: row.cert_ack_at ? 'reply' : 'ack', by: row.cert_ack_by || '', when: kstInputValue(now), whenEdited: false, text: '', error: ''};
}

/** Why the record cannot be sent yet. The backend enforces the same rules. */
export function responseBlock(draft) {
  if (draft.kind === 'ack') return draft.by.trim() ? '' : 'CERT 담당자를 입력하세요';
  return draft.text.trim() ? '' : '회신 내용을 입력하세요';
}

/** An untouched time goes as null so the server's clock decides: minutes alone can fall before an escalation in the same minute. */
export function responseBody(draft) {
  if (draft.kind === 'reply') return {text: draft.text.trim()};
  return {received_by: draft.by.trim(), received_at: draft.whenEdited ? draft.when || null : null, note: draft.text.trim()};
}

const SUMMARY_NOTE_LENGTH = 40;

/** One line for a finished request. A long note shows its start; the whole note is one click away. */
export function requestSummary(request) {
  const {target, status, handled_at: handled, note} = request;
  const start = note && note.length > SUMMARY_NOTE_LENGTH ? `${note.slice(0, SUMMARY_NOTE_LENGTH)}…` : note;
  return [target, REQUEST_STATUSES[status].label, handled ? handled.slice(11, 16) : '', start].filter(Boolean).join(' · ');
}

/**
 * 소요 시간(접수 → 관제 종결) for the ticket list (P6-8). The two most significant units only:
 * under 1 hour "5분 19초", 1 hour or more "1시간 58분"(초 생략), 1 day or more "2일 3시간". A zero sub-unit is dropped.
 * Differs from the backend ticket_labels.duration_text only above 1 hour, where that one keeps lower nonzero units
 * (e.g. "1시간 2분 30초"); the three example forms match. soc_duration_sec comes from the backend (soc_close).
 */
export function socDuration(seconds) {
  if (seconds == null) return '—';
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60), s = seconds % 60;
  const units = d ? [[d, '일'], [h, '시간']] : h ? [[h, '시간'], [m, '분']] : [[m, '분'], [s, '초']];
  return units.filter(([n]) => n).map(([n, u]) => `${n}${u}`).join(' ') || '0초';
}

/** The status a list row shows: an escalated ticket (even after CERT completion) reads "CERT 이관"; a ticket closed
 * without escalation reads "종결"; otherwise its own status. Driven by the backend's soc_close_kind. */
export function listStatus(row) {
  return row.soc_close_kind === 'escalated' ? 'escalated' : row.soc_close_kind === 'closed' ? 'closed' : row.status;
}

/** Null means nothing has been closed yet: that is "no record", never zero. */
export function durationText(seconds) {
  if (seconds == null) return '기록 없음';
  if (seconds < 60) return `${seconds}초`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}분`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)}시간`;
  return `${(seconds / 86400).toFixed(1)}일`;
}

/** Pre-filled values of a new ticket. A reply alert is credited the way the traffic really went, as the backend does. */
export function eventDefaults(row) {
  const severity = String(row.severity || '').toLowerCase();
  return {
    title: String(row.signature || row.summary || '이벤트 확인').slice(0, 200),
    severity: SEVERITIES[severity] ? severity : 'medium',
    src: row.actor?.ip || row.n_src || '',
    label: row.actor?.label || row.src_label || '',
  };
}

/** Which stages the ticket really went through. A skipped stage stays visibly skipped. */
export function reachedStages(ticket, history) {
  const reached = new Set(['new', ticket.status]);
  history.forEach(h => { if (STATUSES[h.to_value]) reached.add(h.to_value); });
  return reached;
}

// Stage lock (2026-11-18 D1·D3·D4·D6): the same rules the server enforces with 409, said before the click.
export const START_FIRST = '분석 시작 후 입력할 수 있습니다 — 위의 [분석 시작]을 먼저 누르세요';

/** What escalation still needs, all as saved (the server checks the stored ticket, not the form). */
export function escalationMissing(ticket) {
  const missing = [];
  if (!ticket.attack_success || ticket.attack_success === 'unknown') missing.push("공격 결과('미확인' 제외)");
  if (!(ticket.recommendation || '').trim()) missing.push('권고 조치');
  if (!Number(ticket.memos_this_cycle)) missing.push('근거 메모 1건');
  return missing;
}

/** What the screen offers, with the reason when not. The backend enforces the same rules.
 *  unsaved: names of panels holding changes not saved yet ('판정', '기본 정보'); 이관·종결 wait for them to be saved. */
export function ticketRules(ticket, requests, unsaved = '') {
  const {status, verdict} = ticket;
  const open = requests.filter(r => r.status === 'requested').length;
  const notStarted = status === 'new' ? '먼저 분석을 시작하세요' : '';
  const closed = status === 'closed';
  // A ticket closed after escalation reads as CERT 완료 (P6-8 T-3), not 종결; one closed without escalation stays 종결.
  const closedNote = ticket.soc_close_kind === 'escalated' ? 'CERT 완료된 티켓입니다' : '종결된 티켓입니다';
  const missing = escalationMissing(ticket);
  // The memo count restarts at a reopen (D4), so a re-close needs a new memo.
  const memoMissing = Number(ticket.memos_this_cycle) ? '' : '종결 전에 저장할 것: 근거 메모 1건';
  const saveFirst = unsaved ? `저장하지 않은 변경이 있습니다(${unsaved}) — 저장 후 진행하세요` : '';
  return {
    canStart: status === 'new',
    editable: !closed,
    verdictLocked: status === 'escalated',
    // 판정·공격 결과·권고 조치와 메모는 분석 시작 뒤(D1). 종결 뒤 메모는 지금처럼 남길 수 있다.
    analysisBlock: notStarted ? START_FIRST : '',
    memoBlock: notStarted ? START_FIRST : '',
    requestBlock: notStarted || (closed ? closedNote : ''),
    // 저장 안 한 변경이 있으면 그것을 먼저 말한다: 저장된 값으로만 판단하므로, 판정을 바꾸고 저장하지 않았는데
    // "판정을 먼저 입력하세요"가 나오면 헷갈린다(팀장 점검 11/18). 분석 시작 전·종결·이관 상태가 그보다 앞선다.
    escalateBlock: notStarted || (closed ? closedNote : status === 'escalated' ? '이미 이관되었습니다' : saveFirst
      || (verdict !== 'true_positive' ? '정탐으로 판정해야 이관할 수 있습니다' : missing.length ? `이관 전에 저장할 것: ${missing.join(', ')}` : '')),
    closeBlock: notStarted || (closed ? '이미 종결되었습니다' : saveFirst
      || (verdict === 'pending' ? '판정을 먼저 입력하세요' : open ? `처리 결과가 없는 차단 요청이 ${open}건 있습니다` : memoMissing)),
    canReopen: closed,
  };
}

/** The ticket's last memo text, or null. The server refuses the same text again (409 duplicate_comment, D6). */
export function lastMemo(history) {
  for (let i = (history || []).length - 1; i >= 0; i--) {
    if (history[i].action === 'comment') return history[i].note ?? '';
  }
  return null;
}

// 판정 패널의 [저장]은 판정·공격 결과·권고 조치와 메모를 함께 저장하므로, 같은 메모 하나 때문에 판정 변경도 막힌다는 점을 말한다.
export const SAME_MEMO_NOTE = '직전 메모와 같은 내용입니다. 메모를 지우거나 고친 뒤 저장하세요 — 이 [저장]은 판정·공격 결과·권고 조치 변경도 함께 저장합니다.';

export const sameAsLastMemo = (history, text) => {
  const last = lastMemo(history);
  return Boolean((text || '').trim()) && last !== null && last.trim() === text.trim();
};

// 409 codes of the stage lock, in words that say what to do. Other refusals keep the server's own Korean message.
const TICKET_ERRORS = {
  not_started: '분석을 시작한 뒤 입력할 수 있습니다. 먼저 [분석 시작]을 누르세요.',
  duplicate_comment: '직전 메모와 같은 내용이라 저장하지 않았습니다.',
  attack_result_required: "공격 결과('미확인' 제외)를 저장한 뒤 이관할 수 있습니다.",
  recommendation_required: '권고 조치를 저장한 뒤 이관할 수 있습니다.',
};
export const ticketErrorText = err => TICKET_ERRORS[err?.code] || err?.message || '요청을 처리하지 못했습니다';
