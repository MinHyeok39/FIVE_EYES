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
};
export const REQUEST_STATUSES = {
  requested: {label: '처리 대기', color: '#E2A23B'},
  done: {label: '완료', color: '#22D3EE'},
  rejected: {label: '거절', color: '#94A3B8'},
};
export const HISTORY_ACTIONS = {
  create: '생성', status: '상태 변경', field: '항목 변경', comment: '메모', attach_event: '근거 추가', response_request: '차단 요청',
  response_update: '차단 요청 처리', escalate: 'CERT 이관', cert_ack: 'CERT 접수 확인', cert_reply: 'CERT 회신', close: '종결', reopen: '재개', report_export: '보고서 내보내기',
};
export const MAX_EVENTS = 50;
export const REPORT_FORMATS = [
  {id: 'md', icon: '📝', label: 'Markdown (.md)', failure: 'Markdown 생성 실패 — 다시 시도해 주세요'},
  {id: 'pdf', icon: '📄', label: 'PDF (.pdf)', failure: 'PDF 생성 실패 — Markdown으로 받아 주세요'},
];
export const reportUrl = (id, format) => `/api/tickets/${id}/report?format=${format}`;
export const reportName = (id, format) => `${id}-이관보고서.${format}`;
/** Arrow keys wrap around the menu. */
export const nextMenuIndex = (current, step, length) => (current + step + length) % length;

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

/** The banner on an escalated ticket. Null when there is nothing to say. */
export function escalationBanner(escalation, status) {
  if (!escalation || status !== 'escalated') return null;
  if (escalation.stage === 'replied') return {text: 'CERT 이관됨 · 회신 수신', overdue: false};
  const ack = escalation.stage === 'acked' ? ' · 접수 확인' : '';
  return {text: `CERT 이관됨${ack} · 회신 대기 ${elapsedText(escalation.elapsed_seconds)}`, overdue: escalation.overdue};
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

/** What the screen offers, with the reason when not. The backend enforces the same rules. */
export function ticketRules(ticket, requests) {
  const {status, verdict} = ticket;
  const open = requests.filter(r => r.status === 'requested').length;
  const notStarted = status === 'new' ? '먼저 분석을 시작하세요' : '';
  const closed = status === 'closed';
  return {
    canStart: status === 'new',
    editable: !closed,
    verdictLocked: status === 'escalated',
    requestBlock: notStarted || (closed ? '종결된 티켓입니다' : ''),
    escalateBlock: notStarted || (closed ? '종결된 티켓입니다' : status === 'escalated' ? '이미 이관되었습니다' : verdict !== 'true_positive' ? '정탐으로 판정해야 이관할 수 있습니다' : ''),
    canRecordReply: status === 'escalated',
    canAck: status === 'escalated',
    closeBlock: notStarted || (closed ? '이미 종결되었습니다' : verdict === 'pending' ? '판정을 먼저 입력하세요' : open ? `처리 결과가 없는 차단 요청이 ${open}건 있습니다` : ''),
    canReopen: closed,
  };
}
