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
// The intro leaves out the web 4xx/5xx layer (10-7); the console, the API and the reports keep it.
export const INTRO_HIDDEN_LAYERS = ['l4_web_error'];

export function topAttacks(data) {
  const grouped = new Map();
  data.signatures.forEach(s => {
    const item = grouped.get(s.sid_label) || {sid: s.sid_label, message: s.message, count: 0, fp: 0};
    item.count += s.count;
    item.fp += s.false_positive_suspect;
    grouped.set(s.sid_label, item);
  });
  return [...grouped.values()].sort((a, b) => b.count - a.count).slice(0, 5);
}

/** Bar length against the first row: rows of one list share a unit, so this compares like with like. */
const ratios = values => {
  const max = Math.max(0, ...values);
  return values.map(v => (max ? v / max : 0));
};

/** Top five attacker addresses, then the NAT row. The NAT row is not ranked, so it gets no bar. */
export function attackerRows(data) {
  const {top, nat_row: nat, basis} = data.attacker_ips;
  const bars = ratios(top.map(t => t.count));
  const rows = top.map((t, i) => ({key: t.ip, ip: t.ip, label: t.label, value: t.count, title: basis, ratio: bars[i]}));
  if (nat.count) rows.push({key: 'nat', ip: nat.ips.join(', '), label: NAT_LABEL, value: nat.count, title: NAT_TITLE, ratio: null});
  return rows;
}

export function attackRows(data) {
  const top = topAttacks(data);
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
 * length (decision B-2). Named without the L1-L3 prefix and without the web 4xx/5xx row (10-7).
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
