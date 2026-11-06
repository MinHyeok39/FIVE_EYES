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
