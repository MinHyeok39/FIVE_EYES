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

export function topAttacks(data, limit = 5) {
  const grouped = new Map();
  data.signatures.forEach(s => {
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

export function targetRows(data) {
  return data.targets.map(t => ({key: t.id, ip: t.ip, label: t.label, value: t.count}));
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

/** The KPI card's comparison in the intro's words: the intro always compares one day with the day before. */
export function introDelta(card) {
  const delta = deltaText(card);
  return {text: delta.text.replace('직전 기간 대비', '전일 대비').replace('직전 기간', '전일'), tone: delta.tone};
}

/**
 * The right column of 10-9: accumulated events with the response status, attacker IPs, victim IPs, attack names, then the
 * console button. Height it needs at each size step of the intro CSS (style.css media queries), worked out from the CSS
 * values: panel padding and heading, the total, the three status strips (10-10: Snort strip removed), rows, the victim
 * tiles, the 36px button and four 12px gaps. Basis: attackers 6 rows (Top5 + NAT) and attack names 5; Top3: attackers 3 +
 * NAT, attack names 3. The column runs from top to INTRO_FOOT above the bottom of the window.
 * Calculation: ~/fe-notes/ref/p1010_calc/heights.py (10-9 with four strips: p109_calc, 846/738, 900/780, 1018/874).
 */
export const INTRO_COLUMN = {
  compact: {top: 12, top5: 819, top3: 711},
  default: {top: 16, top5: 870, top3: 750},
  large: {top: 20, top5: 982, top3: 838},
};
export const INTRO_FOOT = 36;
// Top5 only with this much to spare, so a few pixels of font difference never push the button off the column.
export const TOP5_SPARE = 24;
// The size steps of the intro CSS, checked in this order; none of them matching is 'default'. Same conditions as style.css.
export const INTRO_MEDIA = [
  ['stacked', '(max-width: 1100px), (max-height: 679px)'],
  ['compact', '(max-width: 1500px) and (max-height: 860px), (max-width: 1340px)'],
  ['large', '(min-width: 1800px) and (min-height: 1000px)'],
];

/**
 * Which layout a window gets (10-9 decision, tried top down), from its CSS size step and its real height:
 * 1. 'column' with Top5 when the column has TOP5_SPARE px or more left over;
 * 2. 'column' with Top3 when that fits;
 * 3. otherwise 'classic', the 10-7 layout (accumulated events top left, Top5).
 * A stacked screen keeps 'classic': the panels follow one another there, so nothing has to fit.
 */
export function introLayout(size, height) {
  if (!INTRO_COLUMN[size]) return {size, layout: 'classic', top: 5};
  const {top, top5, top3} = INTRO_COLUMN[size], room = height - top - INTRO_FOOT;
  if (room - top5 >= TOP5_SPARE) return {size, layout: 'column', top: 5, room, spare: room - top5};
  if (room >= top3) return {size, layout: 'column', top: 3, room, spare: room - top3};
  return {size, layout: 'classic', top: 5, room, spare: room - top5};
}
