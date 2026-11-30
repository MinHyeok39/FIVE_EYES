/**
 * The intro's URL keys: ?map=globe|flat keeps the attack map view (like the console filters), ?trend=1h|24h|7d the period
 * of the two trend charts (10-7), ?perf=1 shows the load test, ?transition=1 previews the entry effect of the console
 * button (lib/transition; the key goes away once the effect is settled). None of them goes to the console.
 */
export const MAP_VIEWS = ['globe', 'flat'];
// The trend charts' periods: the console's /api/timeseries ranges, so the buckets follow the console's rule.
export const TREND_RANGES = [['1h', '1시간', '최근 1시간'], ['24h', '24시간', '최근 24시간'], ['7d', '7일', '최근 7일']];
export const DEFAULT_TREND = '24h';

export function mapViewOf(search) {
  const view = new URLSearchParams(search).get('map');
  return MAP_VIEWS.includes(view) ? view : 'globe';
}

/** The same query with the view set; every other key stays. */
export function withMapView(search, view) {
  const p = new URLSearchParams(search);
  p.set('map', view);
  return '?' + p.toString();
}

/** 1h, 24h or 7d; any other value is 24h. */
export function trendRangeOf(search) {
  const range = new URLSearchParams(search).get('trend');
  return TREND_RANGES.some(([key]) => key === range) ? range : DEFAULT_TREND;
}

/** The same query with the trend period set; every other key stays. */
export function withTrendRange(search, range) {
  const p = new URLSearchParams(search);
  p.set('trend', range);
  return '?' + p.toString();
}

export const trendLabel = range => (TREND_RANGES.find(([key]) => key === range) || TREND_RANGES[1])[2];

/**
 * The query to put in the address bar when ?trend= holds a value that is not a period (the screen already shows 24h), so the
 * address says what the screen shows. null when nothing needs fixing, including when there is no trend key at all.
 */
export function trendFix(search) {
  const p = new URLSearchParams(search);
  if (!p.has('trend') || TREND_RANGES.some(([key]) => key === p.get('trend'))) return null;
  return withTrendRange(search, DEFAULT_TREND);
}

/** The intro-only keys leave when going to the console. */
export function withoutIntroKeys(search) {
  const p = new URLSearchParams(search);
  for (const key of ['map', 'perf', 'trend', 'transition']) p.delete(key);
  const rest = p.toString();
  return rest ? '?' + rest : '';
}

export function perfOn(search) {
  return new URLSearchParams(search).get('perf') === '1';
}

/** The entry effect preview: on only with transition=1. */
export function transitionOn(search) {
  return new URLSearchParams(search).get('transition') === '1';
}
