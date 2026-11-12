/**
 * Time axis ticks on whole clock boundaries in KST (10-10). The charts' buckets are fixed and start on whole spans (the API
 * fills empty ones with 0), so the boundary buckets always exist and are evenly spaced: 15 minutes for up to 2 hours,
 * 1 hour up to 12 hours, 6 hours up to 2 days, then 1 day (1h → 15 min, 24h → 6 h, 7d → 1 day).
 * Without this the category axis picked every Nth bucket counted back from the last one (recharts minTickGap), so the
 * labels fell on odd minutes and the last gap differed (14:28/14:43/14:58/15:16).
 * Not connected yet: hooking it into Charts.jsx (the intro and the console's four time charts, as
 * `<XAxis ticks={timeTicks(times)} interval="equidistantPreserveStart">`) is the console session's first item.
 */
const KST_OFFSET = 9 * 3600; // Korea keeps no daylight saving time.
export const TICK_STEPS = [[2 * 3600, 900], [12 * 3600, 3600], [2 * 86400, 21600], [Infinity, 86400]];

export function tickStep(first, last) {
  return TICK_STEPS.find(([upTo]) => last - first <= upTo)[1];
}

/** times: the bucket start times (epoch seconds) in order. Returns the ones on a boundary of the step for that span. */
export function timeTicks(times) {
  if (times.length < 2) return [...times];
  const step = tickStep(Number(times[0]), Number(times[times.length - 1]));
  return times.filter(t => (Number(t) + KST_OFFSET) % step === 0);
}
