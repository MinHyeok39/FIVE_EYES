/**
 * Time axis ticks on whole clock boundaries in KST (10-10). The charts' buckets are fixed and start on whole spans (the API
 * fills empty ones with 0), so the boundary buckets always exist and are evenly spaced: 15 minutes for up to 2 hours,
 * 1 hour up to 12 hours, 6 hours up to 2 days, then 1 day (1h → 15 min, 24h → 6 h, 7d → 1 day).
 * Without this the category axis picked every Nth bucket counted back from the last one (recharts minTickGap), so the
 * labels fell on odd minutes and the last gap differed (14:28/14:43/14:58/15:16).
 * Connected in Charts.jsx (P7-2): the intro trend charts and the console's time charts use these same rules.
 * With the drawn width (P7-2 decision 3), the step is the densest candidate for the window that keeps about 80 px between
 * labels (5th round: 90→80, so the 402 px threat-trend chart draws 6-hour labels over 24 h instead of 12-hour):
 * 1 hour 5·10·15·30 minutes, 24 hours 1·2·3·6·12 hours, 7 days 1·2 days. Date labels ("11/06", 7 days) are short
 * and need less room: about 60 px of chart width, which is 55 px of the drawn axis (4th round: the intro's 456 px chart
 * draws a 402 px axis, so one day is 57 px and the week keeps its 7 day labels; at 318 px it takes 2 days). Without a
 * width (a chart not measured yet) the 10-10 step above stays.
 */
const KST_OFFSET = 9 * 3600; // Korea keeps no daylight saving time.
const DAY = 86400;
export const TICK_STEPS = [[2 * 3600, 900], [12 * 3600, 3600], [2 * 86400, 21600], [Infinity, 86400]];
/** Candidate steps by window length, densest first. Each divides a KST day or is a whole number of days. */
export const TICK_CANDIDATES = [[2 * 3600, [300, 600, 900, 1800]], [12 * 3600, [900, 1800, 3600, 7200, 10800]],
  [2 * 86400, [3600, 7200, 10800, 21600, 43200]], [Infinity, [DAY, 2 * DAY]]];
export const LABEL_GAP_PX = 80;
export const DATE_LABEL_GAP_PX = 55;

/** The step for a window from first to last (epoch seconds). plotWidth: the drawn width of the time axis in px. */
export function tickStep(first, last, plotWidth = 0) {
  const span = last - first;
  if (!(plotWidth > 0) || !(span > 0)) return TICK_STEPS.find(([upTo]) => span <= upTo)[1];
  const steps = TICK_CANDIDATES.find(([upTo]) => span <= upTo)[1];
  const gap = steps[0] >= DAY ? DATE_LABEL_GAP_PX : LABEL_GAP_PX;
  return steps.find(step => (step / span) * plotWidth >= gap) ?? steps[steps.length - 1];
}

/** times: the bucket start times (epoch seconds) in order. Returns the ones on a boundary of the step for that span. */
export function timeTicks(times, plotWidth = 0) {
  if (times.length < 2) return [...times];
  const step = tickStep(Number(times[0]), Number(times[times.length - 1]), plotWidth);
  return times.filter(t => (Number(t) + KST_OFFSET) % step === 0);
}

/** Tick label: "HH:mm", or the date ("MM/DD") at a step of a day or more and at KST midnight. */
export function tickLabel(t, step) {
  const iso = new Date((Number(t) + KST_OFFSET) * 1000).toISOString(), time = iso.slice(11, 16);
  return step >= DAY || time === '00:00' ? iso.slice(5, 10).replace('-', '/') : time;
}

/** Bucket spans for charts that make their own buckets: each divides a KST day, so boundary buckets exist. */
const BUCKET_SPANS = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, DAY];

/** The finest span that keeps a window of `seconds` within maxBuckets buckets (a whole number of days past one day). */
export function bucketSpan(seconds, maxBuckets) {
  const least = seconds / maxBuckets;
  return BUCKET_SPANS.find(s => s >= least) ?? Math.ceil(least / DAY) * DAY;
}

/** Start of the bucket holding t, counted from KST midnight, so its ticks fall on the same boundaries as the API's. */
export const bucketStart = (t, span) => Math.floor((Number(t) + KST_OFFSET) / span) * span - KST_OFFSET;
