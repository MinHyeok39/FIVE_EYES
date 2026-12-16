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

test('victim rows are unchanged', () => {
  assert.deepEqual(pick(targetRows(funnel), ['ip', 'label', 'value']), before.targets(funnel));
});

// 10-7 changed the response status rows ("대응 현황", was "방어 계층"): no L1-L3 prefix, and the intro leaves out the web
// 4xx/5xx row. 10-10 leaves out the Snort row too. Counts and their basis are the API's, as before.
test('response status rows: three rows without the L prefix, the web row or the Snort row, same counts and basis', () => {
  const expected = before.layers(funnel).filter((_, i) => !['l4_web_error', 'l2_snort'].includes(funnel.layers[i].id))
    .map(r => ({...r, label: r.label.replace(/^L\d /, '')}));
  assert.deepEqual(pick(layerRows(funnel), ['label', 'value', 'title']), expected);
  assert.deepEqual(layerRows(funnel).map(r => r.label), ['방화벽 차단', 'Suricata 내부 탐지', 'Suricata Drop 판정']);
  assert.ok(layerRows(funnel).every(r => !/^L\d/.test(r.label)));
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
  assert.deepEqual(layerRows(funnel).map(r => r.color), funnel.layers.filter(l => !['l4_web_error', 'l2_snort'].includes(l.id)).map(l => LAYER_COLORS[l.id]));
  assert.equal(funnel.layers.length, 5, 'the API answer itself is left as it is (console, reports)');
  assert.ok(layerRows(funnel).every(r => /^#[0-9A-F]{6}$/i.test(r.color)));
});


// 15:2x: both victim tiles put their "(…)" note on a second line, so a 1280px column breaks them the same way.
import {splitTileLabel} from '../src/lib/introView.js';

test('a victim label splits into the name and its trailing note; the text itself is unchanged', () => {
  assert.deepEqual(splitTileLabel('Victim 웹(NAT 이후)'), ['Victim 웹', '(NAT 이후)']);
  assert.deepEqual(splitTileLabel('pfSense WAN(NAT 이전)'), ['pfSense WAN', '(NAT 이전)']);
  assert.deepEqual(splitTileLabel('pfSense WAN (NAT 이전)'), ['pfSense WAN', '(NAT 이전)']);
  assert.deepEqual(splitTileLabel('Victim'), ['Victim', '']);
  assert.deepEqual(splitTileLabel('(NAT)'), ['(NAT)', ''], 'a note alone is not split into an empty name');
  assert.deepEqual(splitTileLabel(undefined), ['', '']);
  for (const t of targetRows(funnel)) assert.equal(splitTileLabel(t.label).join(''), t.label.replace(/\s+\(/, '('));
});

// 10-9: the right column takes the accumulated events when it fits; Top3 when Top5 does not; else the 10-7 layout.
import {CHART_SIDE_BY_SIDE, ENTER_BUTTON, ENTER_GAP, HUD_GAP, HUD_SIDE, HUD_TAB, INTRO_COLUMN, INTRO_ENTER_TOP, INTRO_FOOT, INTRO_GEOMETRY, TOP5_SPARE, chartArea,
        introLayout} from '../src/lib/introView.js';

test('Top3 cuts the attackers to three plus the NAT row and the attack names to three, same values otherwise', () => {
  const many = {attacker_ips: {...attackers.attacker_ips, top: ['1', '2', '3', '4', '5'].map((n, i) => ({ip: '10.0.0.' + n, label: 'h' + n, count: 50 - i}))}};
  assert.deepEqual(attackerRows(many, 3).map(r => r.key), ['10.0.0.1', '10.0.0.2', '10.0.0.3', 'nat']);
  assert.deepEqual(attackerRows(many, 3).slice(0, 3), attackerRows(many).slice(0, 3));
  assert.deepEqual(attackRows(detections, 3), attackRows(detections).slice(0, 3));
  assert.equal(attackerRows(attackers, 3).length, 3, 'fewer than three addresses: all of them and the NAT row');
});

// 10-11: the console button moved to the clock row, so the sidebar starts below it and no longer holds it; the events
// heading shares its row with the fold button (two lines at 260 and 300 px). No 10-7 layout any more: when Top3 does not
// fit either, the sidebar scrolls. Expected values from ~/fe-notes/ref/p1011_calc/heights.py, not from the code.
test('sidebar heights and where it starts, per size step', () => {
  assert.deepEqual(INTRO_COLUMN, {
    compact: {sideTop: 60, top5: 771, top3: 663},
    default: {sideTop: 64, top5: 840, top3: 720},
    large: {sideTop: 68, top5: 934, top3: 790},
  });
});

test('switch points: Top5 with 24px to spare, Top3 below that, the sidebar scrolls where Top3 does not fit', () => {
  const at = (size, h) => { const l = introLayout(size, h); return `${l.layout}/${l.top}${l.scroll ? '/scroll' : ''}`; };
  // 10-11 adjust: the button on the toolbar row, the sidebar 12px below it (p1011b_calc).
  // compact: Top5 from 891, Top3 from 759, scroll below
  assert.equal(at('compact', 891), 'column/5');
  assert.equal(at('compact', 890), 'column/3');
  assert.equal(at('compact', 759), 'column/3');
  assert.equal(at('compact', 758), 'column/3/scroll');
  // default: Top5 from 964, Top3 from 820
  assert.equal(at('default', 964), 'column/5');
  assert.equal(at('default', 963), 'column/3');
  assert.equal(at('default', 820), 'column/3');
  assert.equal(at('default', 819), 'column/3/scroll');
  // large (1000 high and over): Top5 from 1062, Top3 below that; Top3 always fits there (from 894)
  assert.equal(at('large', 1062), 'column/5');
  assert.equal(at('large', 1061), 'column/3');
  assert.equal(at('large', 1000), 'column/3');
  assert.equal(at('stacked', 600), 'stacked/5');
  for (const size of ['compact', 'default', 'large']) for (const h of [680, 700, 800, 900, 1000, 1200]) assert.notEqual(introLayout(size, h).layout, 'classic');
});

test('the check sizes (1906x1075 is the team lead Chrome full screen)', () => {
  const at = (size, h) => { const l = introLayout(size, h); return `${l.layout}/${l.top}${l.scroll ? '/scroll' : ''}`; };
  assert.equal(at('large', 1080), 'column/5'); // 1920x1080: 42px to spare
  assert.equal(at('large', 1075), 'column/5'); // 1906x1075: 37px to spare
  assert.equal(at('default', 936), 'column/3'); // 1920x936
  assert.equal(at('default', 900), 'column/3'); // 1440x900
  assert.equal(at('compact', 800), 'column/3'); // 1280x800
  assert.equal(at('compact', 768), 'column/3'); // 1366x768: Top3 fits with 9px
  assert.equal(at('compact', 680), 'column/3/scroll'); // 1280x680
});

test('chart area for the four fold states: side by side from 660px, one at a time below', () => {
  const four = (w, size) => [[true, true], [false, true], [true, false], [false, false]].map(([leftOpen, rightOpen]) => {
    const a = chartArea(w, size, {leftOpen, rightOpen});
    return `${a.width}${a.sideBySide ? '' : '/tabs'}`;
  });
  assert.deepEqual(four(1280, 'compact'), ['628/tabs', '860', '860', '1092']); // 1280x800
  assert.deepEqual(four(1366, 'compact'), ['714', '946', '946', '1178']); // 1366x768
  assert.deepEqual(four(1366, 'default'), ['634/tabs', '906', '906', '1178']); // 1366x900
  assert.deepEqual(four(1440, 'default'), ['708', '980', '980', '1252']); // 1440x900
  assert.deepEqual(four(1920, 'default'), ['1188', '1460', '1460', '1732']); // 1920x936 and 1920x847
  assert.deepEqual(four(1906, 'large'), ['970', '1342', '1342', '1714']); // 1906x1075
  assert.deepEqual(four(1920, 'large'), ['984', '1356', '1356', '1728']); // 1920x1080
});

test('the console button sits left of the toolbar with its top on the toolbar top; sidebar and folded tab 8px or more below', () => {
  assert.deepEqual(INTRO_ENTER_TOP, {compact: 12, default: 16, large: 20}, 'the toolbar top (--hud-top) of each size step');
  assert.ok(ENTER_GAP >= 8);
  for (const [size, {sideTop}] of Object.entries(INTRO_COLUMN)) {
    const g = INTRO_GEOMETRY[size], buttonBottom = INTRO_ENTER_TOP[size] + ENTER_BUTTON;
    assert.equal(sideTop - buttonBottom, ENTER_GAP, `${size}: sidebar (and the folded tab, which sits at its top) ${ENTER_GAP}px below the button`);
    assert.ok(HUD_SIDE + g.tool + HUD_GAP > HUD_SIDE + g.tool, 'one gap between the button and the toolbar');
  }
});

test('style.css holds the same numbers as these tables', async () => {
  const {readFileSync} = await import('node:fs');
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  const block = start => css.slice(css.indexOf(start), css.indexOf('}', css.indexOf(start)));
  const value = (text, name) => Number(new RegExp(`--${name}: (\\d+)px`).exec(text)?.[1]);
  const base = block('.intro { --hud-col:'), compact = block('  .intro { --hud-col: 260px'), large = block('  .intro { --hud-col: 400px');
  assert.deepEqual([value(base, 'hud-col'), value(base, 'hud-tool'), value(base, 'hud-top')], [INTRO_GEOMETRY.default.col, INTRO_GEOMETRY.default.tool, INTRO_ENTER_TOP.default]);
  assert.deepEqual([value(compact, 'hud-col'), value(compact, 'hud-top')], [INTRO_GEOMETRY.compact.col, INTRO_ENTER_TOP.compact]);
  assert.deepEqual([value(large, 'hud-col'), value(large, 'hud-tool'), value(large, 'hud-top')], [INTRO_GEOMETRY.large.col, INTRO_GEOMETRY.large.tool, INTRO_ENTER_TOP.large]);
  assert.deepEqual([value(base, 'hud-side'), value(base, 'hud-gap'), value(base, 'hud-tab'), value(base, 'hud-foot'), value(base, 'hud-enter-gap')], [HUD_SIDE, HUD_GAP, HUD_TAB, INTRO_FOOT, ENTER_GAP]);
  assert.ok(css.includes('--hud-side-top: calc(var(--hud-top) + 36px + var(--hud-enter-gap));'));
  assert.ok(/\.hud-enter \{ position: absolute; top: var\(--hud-top\);/.test(css), 'button top = toolbar top');
  assert.ok(/\.hud-tools \{ position: absolute; top: var\(--hud-top\);/.test(css));
  // Bottom edges line up: both columns end at --hud-foot; the sidebar fills its column and the last panel takes what is left.
  assert.ok(css.includes('.hud-col-left { top: var(--hud-left-top); bottom: var(--hud-foot);') && css.includes('.hud-col-right { top: var(--hud-side-top); bottom: var(--hud-foot);'));
  assert.ok(css.includes('.hud-side { display: flex; flex: 1 1 auto;') && css.includes('.hud-side > :last-child { flex: 1 0 auto; }'));
  assert.ok(css.includes('.intro.side-closed .hud-bottom { right: calc(var(--hud-side) + var(--hud-tool) + var(--hud-gap) + var(--hud-tab) + 20px); }'));
  assert.ok(css.includes('@container hud-trends (width < 660px)') && CHART_SIDE_BY_SIDE === 660);
  assert.ok(/\.intro\.presenting \.hud-enter \{[^}]*opacity: \.45/.test(css), 'presenting: small and faint like the toolbar');
});

test('the sidebar folds like the recent alerts: toggle in its head, a tab at the right edge, open by default, in memory', async () => {
  const {readFileSync} = await import('node:fs');
  const page = readFileSync(new URL('../src/pages/IntroPage.jsx', import.meta.url), 'utf8');
  assert.ok(page.includes('className="hud-side-toggle" aria-expanded="true" aria-controls="hud-side-panel"'));
  assert.ok(/className=\{'hud-side-tab'[^}]*\} hidden=\{open\} aria-expanded="false"/.test(page));
  assert.ok(page.includes('const [sideOpen, setSideOpen] = useState(true);'));
  assert.ok(page.includes('<Link className="enter-button hud-enter"'), 'the console button outside the panels, so presenting keeps it');
  assert.ok(!page.includes("layout.layout === 'column'"), 'no 10-7 layout switch left');
});

// Commit C (11-12): the intro leaves Snort out (stopped at 12:39, Suricata only). Console, API defaults and the daily report keep it.
import {INTRO_LEFT_OUT_ENGINES, introTotal} from '../src/lib/introView.js';

test('the attack name Top leaves Snort signatures out, http_inspect (GID 120) included', () => {
  assert.deepEqual(INTRO_LEFT_OUT_ENGINES, ['snort']);
  const data = {signatures: [
    {engine: 'snort', sid_label: '120:3', message: '(http_inspect) NO CONTENT-LENGTH', count: 900, false_positive_suspect: 0},
    {engine: 'snort', sid_label: '1000101', message: 'CUSTOM WEB SQLi', count: 70, false_positive_suspect: 0},
    {engine: 'suricata', sid_label: '1000101', message: 'CUSTOM WEB SQLi', count: 30, false_positive_suspect: 0},
    {engine: 'suricata', sid_label: '2049400', message: 'ET SCAN', count: 12, false_positive_suspect: 0},
  ]};
  assert.deepEqual(topAttacks(data).map(a => [a.sid, a.count]), [['1000101', 30], ['2049400', 12]], 'Suricata counts only, no 120:3');
  assert.deepEqual(attackRows(data, 3).map(r => r.label), ['(1000101) CUSTOM WEB SQLi', '(2049400) ET SCAN']);
});

test('the accumulated total leaves the Snort alerts out, now and the day before, with the API percent rule', () => {
  const all = {total_events: {value: 1000, previous: 800}, cards: {ids_detections: {value: 300, previous: 200}}};
  const suricata = {cards: {ids_detections: {value: 250, previous: 150}}};
  const t = introTotal(all, suricata);
  assert.deepEqual([t.value, t.previous, t.delta, t.delta_pct, t.snort], [950, 750, 200, 26.7, 50]);
  assert.equal(introDelta(t).text, '전일 대비 +26.7%');
  const noPrevious = introTotal({...all, total_events: {value: 1000, previous: null}}, suricata);
  assert.deepEqual([noPrevious.value, noPrevious.previous, noPrevious.delta_pct], [950, null, null]);
  assert.equal(introDelta(noPrevious).text, '전일 비교 불가');
  assert.equal(introTotal(all, null), null, 'nothing until both answers are in');
  assert.equal(introTotal(all, {cards: {ids_detections: {value: 300, previous: 200}}}).value, 1000, 'no Snort: the same total');
});

test('the intro asks the Suricata-only KPI over the same window and draws no Snort series', async () => {
  const {readFileSync} = await import('node:fs');
  const page = readFileSync(new URL('../src/pages/IntroPage.jsx', import.meta.url), 'utf8');
  assert.ok(page.includes("useApi(`/api/kpi?${QUERY}&engine=suricata`, auth, tick)"));
  assert.ok(page.includes('const total = introTotal(kpi.data, kpiSuricata.data);'));
  const series = /const DETECTION_SERIES = (\[.*\]);/.exec(page)[1];
  assert.ok(!series.includes('snort') && series.includes('suricata') && series.includes('apache'));
});

test('victim tiles take the Snort alerts off each target (engine=snort funnel, same cached rows)', async () => {
  const snort = {targets: [{id: 'victim', count: 76}, {id: 'wan_vip', count: 1000}]};
  assert.deepEqual(targetRows(funnel, snort).map(t => [t.key, t.value]), [['victim', 9800], ['wan_vip', 234]]);
  assert.deepEqual(targetRows(funnel).map(t => t.value), [9876, 1234], 'without the second answer nothing changes');
  const {readFileSync} = await import('node:fs');
  const page = readFileSync(new URL('../src/pages/IntroPage.jsx', import.meta.url), 'utf8');
  assert.ok(page.includes("useApi(`/api/funnel?${QUERY}&engine=snort`, auth, tick)") && page.includes('targetRows(d.all, d.snort)'));
});
