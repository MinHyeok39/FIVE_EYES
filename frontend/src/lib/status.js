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
