/** The intro's URL keys: ?map=globe|flat keeps the attack map view (like the console filters), ?perf=1 shows the load test. */
export const MAP_VIEWS = ['globe', 'flat'];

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

/** The intro-only keys leave when going to the console. */
export function withoutIntroKeys(search) {
  const p = new URLSearchParams(search);
  p.delete('map');
  p.delete('perf');
  const rest = p.toString();
  return rest ? '?' + rest : '';
}

export function perfOn(search) {
  return new URLSearchParams(search).get('perf') === '1';
}
