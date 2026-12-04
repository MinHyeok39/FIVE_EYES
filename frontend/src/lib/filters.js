export const RANGES = [['1h', '1시간'], ['24h', '24시간'], ['7d', '7일']];
export const DEFAULT_RANGE = '24h';
export const MAX_CUSTOM_MS = 7 * 86400 * 1000;
const VALUES = ['attacker', 'iface', 'engine', 'action', 'type', 'src', 'dport'];

// The filter menu's own values (2026-12-04): everything under 시스템 트래픽 제외. Their number shows on the 필터 button.
export const DETAIL_KEYS = ['iface', 'src', 'dport', 'engine', 'action', 'type'];
export const detailCount = f => DETAIL_KEYS.filter(k => f[k]).length;
/** The menu's 필터 초기화: system traffic left out again and no detail filter. The period and the attacker stay. */
export const MENU_RESET = {excludeSystem: true, ...Object.fromEntries(DETAIL_KEYS.map(k => [k, '']))};

export function parseFilters(search) {
  const p = new URLSearchParams(search);
  const earliest = p.get('earliest') || '', latest = p.get('latest') || '';
  const custom = Boolean(earliest && latest);
  const range = RANGES.some(([k]) => k === p.get('range')) ? p.get('range') : DEFAULT_RANGE;
  const filters = {range, earliest: custom ? earliest : '', latest: custom ? latest : '', custom, excludeSystem: p.get('exclude_system') !== '0'};
  VALUES.forEach(k => { filters[k] = p.get(k) || ''; });
  return filters;
}

/** URL query: only what differs from the default, so plain links stay short. */
export function filterParams(f) {
  const p = new URLSearchParams();
  if (f.custom) {
    p.set('earliest', f.earliest);
    p.set('latest', f.latest);
  } else if (f.range !== DEFAULT_RANGE) {
    p.set('range', f.range);
  }
  if (!f.excludeSystem) p.set('exclude_system', '0');
  VALUES.forEach(k => { if (f[k]) p.set(k, f[k]); });
  return p;
}

/** API query for the endpoints that accept the full filter set. */
export function apiParams(f) {
  const p = filterParams(f);
  p.delete('exclude_system');
  p.set('exclude_system', String(f.excludeSystem));
  if (!f.custom) p.set('range', f.range);
  return p;
}

export function withQuery(path, params) {
  const text = params.toString();
  return text ? `${path}?${text}` : path;
}

export function customRangeError(start, end) {
  if (!start || !end) return '시작과 종료 시각을 모두 입력하세요.';
  const from = new Date(start).getTime(), to = new Date(end).getTime();
  if (Number.isNaN(from) || Number.isNaN(to)) return '시각 형식이 올바르지 않습니다.';
  if (from >= to) return '시작은 종료보다 앞이어야 합니다.';
  if (to - from > MAX_CUSTOM_MS) return '사용자 지정 기간은 최대 7일입니다.';
  return '';
}
