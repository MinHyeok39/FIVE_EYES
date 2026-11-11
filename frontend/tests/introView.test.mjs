// P7-1 stage 2: the intro redesign changes the look only. The numbers and names it shows must stay what 247baa7 showed.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {deltaText} from '../src/lib/format.js';
import {LAYER_COLORS, NAT_LABEL, attackRows, attackerRows, introDelta, layerRows, targetRows, topAttacks} from '../src/lib/introView.js';

// The row calculations of IntroPage.jsx at 247baa7, copied as the reference.
const before = {
  attackers: d => [
    ...d.attacker_ips.top.map(t => ({ip: t.ip, label: t.label, value: t.count, title: d.attacker_ips.basis})),
    ...(d.attacker_ips.nat_row.count ? [{ip: d.attacker_ips.nat_row.ips.join(', '), label: '출발지 불명(NAT)', value: d.attacker_ips.nat_row.count, title: 'NAT로 공격자를 구분할 수 없는 건수. 순위에 넣지 않음'}] : []),
  ],
  attacks: d => {
    const grouped = new Map();
    d.signatures.forEach(s => {
      const item = grouped.get(s.sid_label) || {sid: s.sid_label, message: s.message, count: 0, fp: 0};
      item.count += s.count;
      item.fp += s.false_positive_suspect;
      grouped.set(s.sid_label, item);
    });
    return [...grouped.values()].sort((a, b) => b.count - a.count).slice(0, 5)
      .map(a => ({label: `(${a.sid}) ${a.message}`, value: a.count, title: a.message, flag: a.fp > 0 ? '오탐 의심' : null}));
  },
  targets: d => d.targets.map(t => ({ip: t.ip, label: t.label, value: t.count})),
  layers: d => d.layers.map(l => ({label: `${l.layer} ${l.label}`, value: l.count, title: l.basis})),
  delta: total => deltaText(total).text.replace('직전 기간 대비', '전일 대비').replace('직전 기간', '전일'),
};

const pick = (rows, keys) => rows.map(r => Object.fromEntries(keys.map(k => [k, r[k] ?? null])));

const attackers = {attacker_ips: {basis: '공격자 출발 이벤트 기준', top: [
  {ip: '10.10.10.101', label: 'Artex', count: 7821},
  {ip: '10.10.10.100', label: 'Kali', count: 112},
], nat_row: {ips: ['192.168.20.1'], count: 34}}};
const noNat = {attacker_ips: {...attackers.attacker_ips, nat_row: {ips: [], count: 0}}};
const empty = {attacker_ips: {basis: 'x', top: [], nat_row: {ips: [], count: 0}}};

// Two engines can report one SID; seven SIDs leave two out of the top five; one carries a false positive suspect.
const detections = {signatures: [
  {sid_label: '1000602', message: 'SQLi union', count: 400, false_positive_suspect: 0},
  {sid_label: '1000602', message: 'SQLi union', count: 314, false_positive_suspect: 0},
  {sid_label: '1000101', message: 'XSS script tag', count: 500, false_positive_suspect: 0},
  {sid_label: '2019401', message: 'log4j attempt', count: 90, false_positive_suspect: 3},
  {sid_label: '120:3', message: 'http_inspect', count: 80, false_positive_suspect: 0},
  {sid_label: '1000201', message: 'Brute Force Login', count: 70, false_positive_suspect: 0},
  {sid_label: '1000301', message: 'Directory Traversal', count: 60, false_positive_suspect: 0},
  {sid_label: '1000401', message: 'URL Enumeration', count: 50, false_positive_suspect: 0},
]};

const funnel = {
  targets: [
    {id: 'victim', ip: '192.168.20.10', label: 'Victim 웹(NAT 이후)', count: 9876},
    {id: 'wan_vip', ip: '10.10.10.128', label: 'pfSense WAN(NAT 이전)', count: 1234},
  ],
  layers: [
    {id: 'l1_block', layer: 'L1', label: '방화벽 차단', basis: 'b1', count: 5773},
    {id: 'l2_snort', layer: 'L2', label: 'Snort 경계 탐지', basis: 'b2', count: 795},
    {id: 'l3_suricata', layer: 'L3', label: 'Suricata 내부 탐지', basis: 'b3', count: 3665},
    {id: 'l3_drop', layer: 'L3', label: 'Suricata Drop 판정', basis: 'b4', count: 863},
    {id: 'l4_web_error', layer: 'L4', label: '웹 4xx·5xx (전체 출발지)', basis: 'b5', count: 1234},
  ],
};

test('attacker rows show the same addresses, names, counts and NAT row as before', () => {
  for (const data of [attackers, noNat, empty]) {
    assert.deepEqual(pick(attackerRows(data), ['ip', 'label', 'value', 'title']), before.attackers(data));
  }
  assert.equal(attackerRows(attackers).at(-1).label, NAT_LABEL);
});

test('attack name rows keep the SID grouping, the top five cut and the false positive flag', () => {
  assert.deepEqual(pick(attackRows(detections), ['label', 'value', 'title', 'flag']), before.attacks(detections));
  assert.deepEqual(topAttacks(detections).map(a => a.sid), ['1000602', '1000101', '2019401', '120:3', '1000201']);
  assert.equal(attackRows(detections)[0].value, 714);
  assert.equal(attackRows(detections)[2].flag, '오탐 의심');
});

test('victim and defence layer rows are unchanged', () => {
  assert.deepEqual(pick(targetRows(funnel), ['ip', 'label', 'value']), before.targets(funnel));
  assert.deepEqual(pick(layerRows(funnel), ['label', 'value', 'title']), before.layers(funnel));
});

test('the day comparison reads as before', () => {
  for (const card of [undefined, {previous: 5, delta_pct: 10, delta: 1}, {previous: 100, delta_pct: 0, delta: 0}, {previous: 100, delta_pct: 12.5, delta: 12}, {previous: 100, delta_pct: -20, delta: -20}]) {
    assert.equal(introDelta(card).text, before.delta(card));
  }
  assert.equal(introDelta({previous: 100, delta_pct: 12.5, delta: 12}).text, '전일 대비 +12.5%');
  assert.equal(introDelta({previous: 100, delta_pct: 12.5, delta: 12}).tone, 'up');
});

test('bars compare a row with the first row of its own list; the NAT row and the layers get none', () => {
  assert.deepEqual(attackerRows(attackers).map(r => r.ratio), [1, 112 / 7821, null]);
  assert.equal(attackRows(detections)[0].ratio, 1);
  assert.ok(attackRows(detections).every(r => r.ratio > 0 && r.ratio <= 1));
  assert.ok(layerRows(funnel).every(r => !('ratio' in r)));
});

test('every defence layer has a strip colour from the existing chart colours', () => {
  assert.deepEqual(layerRows(funnel).map(r => r.color), funnel.layers.map(l => LAYER_COLORS[l.id]));
  assert.ok(layerRows(funnel).every(r => /^#[0-9A-F]{6}$/i.test(r.color)));
});

// 14:2x: the L4 number gets the darkest colour of its strip's hue and saturation that reads at 4.5:1 on the intro panel at
// worst (panel rgb(15 23 34 / .85) over the lit sea #3A4756 = rgb(21, 30, 42)). The strip and the console keep #B5653A.
import {CHART} from '../src/lib/format.js';
import {LAYER_NUMBER_COLORS} from '../src/lib/introView.js';

const channel = c => { c /= 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
const luminance = hex => { const [r, g, b] = [1, 3, 5].map(i => channel(parseInt(hex.slice(i, i + 2), 16))); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const WORST = luminance('#151E2A'); // rgb(21, 30, 42)
const contrast = hex => (luminance(hex) + 0.05) / (WORST + 0.05);

test('the L4 number reads at 4.5:1 at worst and is the darkest such colour; its strip stays as it was', () => {
  const rows = layerRows(funnel), l4 = rows.find(r => r.key === 'l4_web_error');
  assert.equal(l4.color, '#B5653A');
  assert.equal(l4.numberColor, '#C26F42');
  assert.equal(LAYER_NUMBER_COLORS.l4_web_error, '#C26F42');
  assert.ok(contrast('#B5653A') < 4.5, String(contrast('#B5653A')));
  assert.ok(contrast('#C26F42') >= 4.5, String(contrast('#C26F42')));
  assert.ok(contrast('#C26E41') < 4.5, 'one step darker (L 50.9%, same hue and saturation) is under 4.5');
  for (const r of rows.filter(r => r.key !== 'l4_web_error')) assert.equal(r.numberColor, r.color, r.key);
  assert.equal(CHART.apache, '#B5653A', 'the console chart colour is unchanged');
});
