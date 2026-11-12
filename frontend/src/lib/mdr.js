// MDR (CrowdStrike Falcon) endpoint detections entered by the analyst. Every rule here mirrors the backend's
// tickets.normalize_mdr_alert; the browser checks run only to refuse bad input before it is sent. The backend decides.
export const MDR_CONSOLE_PREFIX = 'https://falcon.us-2.crowdstrike.com/';
const HOST = /^[A-Za-z0-9-]{1,63}$/;
const SHA256 = /^[0-9a-fA-F]{64}$/;
const FUTURE_MARGIN_MS = 5 * 60 * 1000;
const DETECTION_MAX = 200;
const NOTE_MAX = 1000;

export const MDR_SEVERITIES = {
  critical: {label: 'Critical', color: '#F43F5E'},
  high: {label: 'High', color: '#E07B39'},
  medium: {label: 'Medium', color: '#FACC15'},
  low: {label: 'Low', color: '#64748B'},
  informational: {label: 'Informational', color: '#94A3B8'},
};

export const SOURCES = {
  network: {label: '네트워크', color: '#38BDF8'},
  mdr: {label: 'MDR', color: '#E879F9'},
};

/** The ticket's own severity defaults to the vendor's; informational maps to our lowest tier. The analyst may override. */
export function mdrTicketSeverity(vendorSeverity) {
  if (vendorSeverity === 'informational') return 'low';
  return MDR_SEVERITIES[vendorSeverity] && vendorSeverity !== 'informational' ? vendorSeverity : 'medium';
}

/** Pre-filled ticket title: "<단말> · <탐지명>", trimmed to 200. */
export function mdrTitleDefault(host, detection) {
  const h = (host || '').trim(), d = (detection || '').trim();
  return `${h}${h && d ? ' · ' : ''}${d}`.trim().slice(0, 200);
}

/** First 12 characters of a SHA256, for the table; the whole value is one click away. */
export const shortSha = sha => (sha ? sha.slice(0, 12) : '');

/** field → message for one alert. An empty object means valid. `now` is a Date, injected so tests are deterministic. */
export function mdrAlertErrors(a, now = new Date()) {
  const e = {};
  if (!HOST.test((a.host_name || '').trim())) e.host_name = '단말 이름은 영문·숫자·하이픈 1~63자여야 합니다';
  if (!MDR_SEVERITIES[a.vendor_severity]) e.vendor_severity = '심각도를 선택하세요';
  const detection = (a.detection_name || '').trim();
  if (!detection || detection.length > DETECTION_MAX) e.detection_name = '탐지명을 1~200자로 입력하세요';
  const when = (a.detected_at || '').trim();
  if (!when) e.detected_at = '탐지 시각을 입력하세요';
  else if (Number.isNaN(Date.parse(when))) e.detected_at = '탐지 시각 형식이 올바르지 않습니다';
  else if (Date.parse(when) - now.getTime() > FUTURE_MARGIN_MS) e.detected_at = '탐지 시각이 현재보다 미래입니다';
  const sha = (a.file_sha256 || '').trim();
  if (sha && !SHA256.test(sha)) e.file_sha256 = 'SHA256은 64자리 16진수여야 합니다';
  const url = (a.console_url || '').trim();
  if (url && !url.startsWith(MDR_CONSOLE_PREFIX)) e.console_url = '콘솔 URL은 Falcon 콘솔 주소로 시작해야 합니다';
  if ((a.note || '').length > NOTE_MAX) e.note = '메모는 1000자 이내로 입력하세요';
  return e;
}

/** The JSON the API expects for one alert: empty optionals become null, the hash is stored lower-case. */
export function mdrAlertPayload(a) {
  const trim = v => ((v || '').trim() || null);
  const sha = (a.file_sha256 || '').trim();
  return {
    detected_at: (a.detected_at || '').trim(),
    host_name: (a.host_name || '').trim(),
    vendor_severity: a.vendor_severity,
    detection_name: (a.detection_name || '').trim(),
    file_sha256: sha ? sha.toLowerCase() : null,
    console_url: trim(a.console_url),
    note: trim(a.note),
  };
}

/** The ticket list's "출발지" cell. A network ticket shows its attacker IP (mono); an MDR ticket names the endpoint. */
export function sourceOrigin(ticket) {
  if (ticket.source === 'mdr') return {mono: false, text: `단말 ${ticket.primary_dst || '—'}`};
  return {mono: true, text: ticket.primary_src || '—'};
}

/** What the evidence card says when a ticket has no backend-verified events: a notice, not an error, for MDR tickets. */
export function evidenceEmptyNotice(ticket) {
  return ticket.source === 'mdr'
    ? '근거 이벤트 없음 — 단말 탐지(MDR)로 등록된 티켓입니다'
    : '근거 이벤트가 없습니다';
}

/** The block-request input hint. An MDR ticket has no attacker IP to suggest, so the field is only labelled. */
export function blockTargetPlaceholder(ticket) {
  return ticket.source === 'mdr' ? '차단할 공격자 IP' : (ticket.primary_src || '10.10.10.100');
}
