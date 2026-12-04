export const RESULT_TOO_LARGE = 413;

/**
 * The state shown in the top bar, from the calls of the current screen.
 * A rejected filter value (4xx) says nothing about Splunk; only a failed search (5xx) or lost connection does.
 * Too many results is Splunk working fine on too wide a range, so it is told apart from both.
 */
export function connectionStatus(states, mode) {
  const failed = states.filter(s => s.error);
  if (failed.some(s => !(s.errorStatus >= 400 && s.errorStatus < 500))) return 'error';
  if (failed.some(s => s.errorStatus === RESULT_TOO_LARGE)) return 'too_many';
  return mode || (failed.length ? 'input' : 'connecting');
}

/** The mode the answered calls carry (LIVE or DEMO), lower case, or undefined while none has answered. */
export function modeOf(states) {
  return states.map(s => s.data?.mode).find(Boolean)?.toLowerCase();
}

// "LIVE" is not used: next to the simulated attack map it would read as live attack data.
export const SIEM_CONNECTED = 'SIEM Connected';
export const SIEM_DISCONNECTED = 'SIEM Disconnected';

/** Console top bar: [words, tone] by connectionStatus value, plus the ticket store states. */
export const CONSOLE_STATUS = {
  live: [SIEM_CONNECTED, 'live'],
  demo: ['DEMO · SAMPLE DATA', 'demo'],
  error: [SIEM_DISCONNECTED, 'failed'],
  input: ['입력값 오류', 'demo'],
  too_many: ['결과 과다 · 기간 축소', 'demo'],
  tickets: ['티켓 저장소', 'live'],
  tickets_error: ['티켓 저장소 오류', 'failed'],
  connecting: ['CONNECTING', ''],
};

/** Intro status line: the same states in the intro's own words. Only the connection states read as SIEM. */
export const INTRO_STATUS = {
  live: [SIEM_CONNECTED, ''],
  demo: ['DEMO · 샘플 데이터', ''],
  error: [SIEM_DISCONNECTED, 'failed'],
  input: ['입력값 오류', ''],
  too_many: ['결과 과다 · 기간을 줄여 주세요', ''],
  connecting: ['연결 중', ''],
};

/**
 * The console's SIEM line (2026-12-04): one line at the foot of the sidebar on every console screen, just above the pin,
 * in place of the top bar's badge. The state is decided by the same rule as the badge was (connectionStatus); only the words
 * are the console's own. A lost connection also puts a red chip at the right of the top bar (SIEM_LOST); every other state
 * leaves the bar alone. [words, tone]; the tone colors the dot and, when lost, the line.
 */
export const SIEM_LINE = {
  live: ['SIEM 연결됨', 'live'],
  demo: ['DEMO · 샘플 데이터', 'demo'],
  error: ['SIEM 연결 끊김', 'failed'],
  input: ['입력값 오류', 'demo'],
  too_many: ['결과 과다 · 기간 축소', 'demo'],
  connecting: ['SIEM 확인 중', ''],
};
export const SIEM_LOST = 'SIEM 연결 끊김';

/** The line's tooltip: its state and when it was last decided (KST, seconds). Before the first answer, the state alone. */
export function siemTip(status, checkedAt) {
  const [words] = SIEM_LINE[status] || SIEM_LINE.connecting;
  if (!checkedAt) return words;
  const time = new Date(checkedAt).toLocaleTimeString('en-GB', {timeZone: 'Asia/Seoul', hour12: false});
  return `${words} · 마지막 확인 ${time}`;
}

/**
 * Where the SIEM line takes its state from. A screen that searches Splunk decides it with its own calls (connectionStatus,
 * as the badge did). The ticket screens (tickets, a ticket, CERT 이관, 탐지 개선 후보) search nothing, so there the layout
 * asks /api/health (one makeresults search, on the screen's refresh) and that one answer decides it the same way; an answer
 * that says the search was not authenticated counts as lost.
 */
export function healthStatus(state) {
  if (state.error) return connectionStatus([state], undefined);
  if (!state.data) return 'connecting';
  if (state.data.mode === 'demo') return 'demo';
  return state.data.authenticated_search ? 'live' : 'error';
}
