import {CHART, VERDICT_COLORS, deltaText} from './format.js';

/**
 * What the intro panels show, from the API answers. Moved out of IntroPage unchanged (P7-1 stage 2) so a test can hold
 * the numbers and names to what the page showed before the redesign. ratio and color are display only.
 */
export const NO_DATA = '데이터 없음';
export const NAT_LABEL = '출발지 불명(NAT)';
export const NAT_TITLE = 'NAT로 공격자를 구분할 수 없는 건수. 순위에 넣지 않음';

// Response status ("대응 현황") strips: the colours the console charts already use for the same source.
export const LAYER_COLORS = {l1_block: CHART.block, l2_snort: CHART.snort, l3_suricata: CHART.suricata, l3_drop: VERDICT_COLORS.Drop};
// The intro leaves out the web 4xx/5xx layer (10-7) and the Snort perimeter layer (10-10); the console, the API, the reports
// and the accumulated total keep them.
export const INTRO_HIDDEN_LAYERS = ['l4_web_error', 'l2_snort'];

// The intro leaves Snort out (11-12: Snort stopped at 12:39, Suricata only): the trend's Snort series, Snort signatures in
// the attack name Top (GID 120 http_inspect and the rest) and Snort alerts in the accumulated total. The console, the API
// defaults and the daily report keep them.
export const INTRO_LEFT_OUT_ENGINES = ['snort'];

export function topAttacks(data, limit = 5) {
  const grouped = new Map();
  data.signatures.filter(s => !INTRO_LEFT_OUT_ENGINES.includes(s.engine)).forEach(s => {
    const item = grouped.get(s.sid_label) || {sid: s.sid_label, message: s.message, count: 0, fp: 0};
    item.count += s.count;
    item.fp += s.false_positive_suspect;
    grouped.set(s.sid_label, item);
  });
  return [...grouped.values()].sort((a, b) => b.count - a.count).slice(0, limit);
}

/** Bar length against the first row: rows of one list share a unit, so this compares like with like. */
const ratios = values => {
  const max = Math.max(0, ...values);
  return values.map(v => (max ? v / max : 0));
};

/** Top five (or three, 10-9) attacker addresses, then the NAT row. The NAT row is not ranked, so it gets no bar. */
export function attackerRows(data, limit = 5) {
  const {nat_row: nat, basis} = data.attacker_ips, top = data.attacker_ips.top.slice(0, limit);
  const bars = ratios(top.map(t => t.count));
  const rows = top.map((t, i) => ({key: t.ip, ip: t.ip, label: t.label, value: t.count, title: basis, ratio: bars[i]}));
  if (nat.count) rows.push({key: 'nat', ip: nat.ips.join(', '), label: NAT_LABEL, value: nat.count, title: NAT_TITLE, ratio: null});
  return rows;
}

export function attackRows(data, limit = 5) {
  const top = topAttacks(data, limit);
  const bars = ratios(top.map(a => a.count));
  return top.map((a, i) => ({key: a.sid, label: `(${a.sid}) ${a.message}`, value: a.count, title: a.message, flag: a.fp > 0 ? '오탐 의심' : null, ratio: bars[i]}));
}

/**
 * Victim tiles. leftOut: the same funnel answer for the engines the intro leaves out (engine=snort, commit C); its counts
 * per target are taken off, so the tiles count no Snort alert. Same cached rows, no extra Splunk search.
 */
export function targetRows(data, leftOut) {
  const less = new Map((leftOut?.targets || []).map(t => [t.id, t.count]));
  return data.targets.map(t => ({key: t.id, ip: t.ip, label: t.label, value: t.count - (less.get(t.id) || 0)}));
}

/**
 * A victim tile's label in two lines: the name, then a trailing "(…)" note ("pfSense WAN" / "(NAT 이전)"), so both tiles
 * break the same way at any width. A label without a trailing note stays one line.
 */
export function splitTileLabel(label) {
  const match = /^(.*?)\s*(\([^()]*\))$/.exec(label || '');
  return match && match[1] ? [match[1], match[2]] : [label || '', ''];
}

/**
 * The response status rows. Layers log different things (events, alerts, requests), so they get a colour strip and no bar
 * length (decision B-2). Named without the L1-L3 prefix, without the web 4xx/5xx row (10-7) and the Snort row (10-10).
 */
export function layerRows(data) {
  return data.layers.filter(l => !INTRO_HIDDEN_LAYERS.includes(l.id))
    .map(l => ({key: l.id, label: l.label, value: l.count, title: l.basis, color: LAYER_COLORS[l.id] || CHART.other}));
}

/**
 * The accumulated total without Snort, now and the day before: the whole total less the IDS alerts that are not
 * Suricata. suricataOnly is /api/kpi?engine=suricata over the same window; the backend filters its cached cube rows in
 * Python, so this second answer costs no Splunk search. null until both answers are in. Same percent rule as the API.
 */
export function introTotal(all, suricataOnly) {
  const sum = all?.total_events, ids = all?.cards?.ids_detections, suricata = suricataOnly?.cards?.ids_detections;
  if (!sum || !ids || !suricata) return null;
  const snort = ids.value - suricata.value;
  const value = sum.value - snort;
  const previous = sum.previous == null || ids.previous == null || suricata.previous == null ? null : sum.previous - (ids.previous - suricata.previous);
  const delta = previous == null ? null : value - previous;
  return {value, previous, delta, delta_pct: previous ? Math.round((delta / previous) * 1000) / 10 : null, snort,
          basis: '세 인덱스 이벤트 합계에서 Snort 경보를 뺀 수(인트로만, Suricata 단일화)'};
}

/** The KPI card's comparison in the intro's words: the intro always compares one day with the day before. */
export function introDelta(card) {
  const delta = deltaText(card);
  return {text: delta.text.replace('직전 기간 대비', '전일 대비').replace('직전 기간', '전일'), tone: delta.tone};
}

/**
 * The right sidebar (10-9, reworked in 10-11): accumulated events with the response status, attacker IPs, victim IPs and
 * attack names. Since 10-11 the console button sits left of the toolbar with its top on the toolbar top, so the sidebar
 * starts ENTER_GAP below it and no longer holds it; the events heading shares its row with the sidebar's fold button, which
 * makes it two lines at 260 and 300 px. The sidebar runs down to the same bottom as the recent alerts on the left. Height it needs per size step, from the CSS values (panel padding and heading, the total, three
 * status strips, rows, the victim tiles, three 12px gaps). Basis: attackers 6 rows (Top5 + NAT) and attack names 5; Top3:
 * attackers 3 + NAT, attack names 3. sideTop: where the sidebar starts. Calculation: ~/fe-notes/ref/p1011b_calc/heights.py.
 */
export const INTRO_COLUMN = {
  compact: {sideTop: 60, top5: 771, top3: 663},
  default: {sideTop: 64, top5: 840, top3: 720},
  large: {sideTop: 68, top5: 934, top3: 790},
};
export const INTRO_FOOT = 36;
// Top5 only with this much to spare, so a few pixels of font difference never push a panel off the sidebar.
export const TOP5_SPARE = 24;
// The console button (10-11): 36px high, its top on the toolbar top (--hud-top); the sidebar, and the folded tab at its
// top, start ENTER_GAP below it (8px or more, 10-11 check: they touched).
export const ENTER_BUTTON = 36;
export const ENTER_GAP = 12;
export const INTRO_ENTER_TOP = {compact: 12, default: 16, large: 20};
// Column and toolbar widths per size step and the fixed sizes around them, as in style.css (a test compares the two).
export const INTRO_GEOMETRY = {compact: {col: 260, tool: 32}, default: {col: 300, tool: 32}, large: {col: 400, tool: 36}};
export const HUD_SIDE = 24, HUD_GAP = 12, HUD_TAB = 28;
// Two trend charts side by side from this chart area width, one at a time below it (10-9 container query).
export const CHART_SIDE_BY_SIDE = 660;
// The size steps of the intro CSS, checked in this order; none of them matching is 'default'. Same conditions as style.css.
export const INTRO_MEDIA = [
  ['stacked', '(max-width: 1100px), (max-height: 679px)'],
  ['compact', '(max-width: 1500px) and (max-height: 860px), (max-width: 1340px)'],
  ['large', '(min-width: 1800px) and (min-height: 1000px)'],
];

/**
 * How the sidebar fits a window (tried top down), from its CSS size step and its real height:
 * 1. Top5 when the sidebar has TOP5_SPARE px or more left over;
 * 2. otherwise Top3, and when even that does not fit the sidebar scrolls inside (scroll: true).
 * There is no 10-7 layout any more (10-11). A stacked screen (under 680 high or 1100 wide) keeps Top5, panels in a row.
 */
export function introLayout(size, height) {
  if (!INTRO_COLUMN[size]) return {size, layout: 'stacked', top: 5, scroll: false};
  const {sideTop, top5, top3} = INTRO_COLUMN[size], room = height - sideTop - INTRO_FOOT;
  if (room - top5 >= TOP5_SPARE) return {size, layout: 'column', top: 5, room, spare: room - top5, scroll: false};
  return {size, layout: 'column', top: 3, room, spare: room - top3, scroll: room < top3};
}

/**
 * The trend chart area between the left column (recent alerts) and the right sidebar: each side gives way to a thin tab
 * when folded (10-11), so the charts grow to the left, to the right or both. Side by side from CHART_SIDE_BY_SIDE px.
 */
export function chartArea(width, size, {leftOpen = true, rightOpen = true} = {}) {
  const g = INTRO_GEOMETRY[size];
  const left = HUD_SIDE + (leftOpen ? g.col : HUD_TAB) + 20;
  const right = HUD_SIDE + g.tool + HUD_GAP + (rightOpen ? g.col : HUD_TAB) + 20;
  const area = width - left - right;
  return {width: area, sideBySide: area >= CHART_SIDE_BY_SIDE};
}
