// 발표 캡처용 문구(12/2): 숫자를 만드는 산식은 그대로이고 화면의 말만 바뀐다.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {ACTIONS} from '../src/lib/format.js';

let server, page;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  page = await server.ssrLoadModule('/src/pages/OverviewPage.jsx');
});
after(() => server.close());

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const state = data => ({data, error: '', loading: false});
const kpi = (wdrop, alert) => ({cards: Object.fromEntries(['attack_attempts', 'ids_detections', 'ips_drop_verdict', 'fw_block', 'active_attacker_ips'].map(key => [key,
  {value: 10, previous: 20, delta: -10, delta_pct: -50, basis: '기준', by_layer: {fw: 690, ids: 745, web: 222}}])),
  suricata_actions: [{action: 'Drop', label: 'Drop 판정', count: 694}, {action: 'wDrop', label: '차단 룰(미차단)', count: wdrop}, {action: 'alert', label: '경보만', count: alert}], excluded_system_events: 7});

test('the action that only raised an alert reads "경보만", and the Drop note says Suricata log and Inline IPS mode', () => {
  assert.equal(ACTIONS.alert[0], '경보만');
  assert.equal(ACTIONS.Drop[2], 'Suricata 로그의 Drop 표시. Inline IPS 모드');
  const source = read('../src/pages/OverviewPage.jsx');
  assert.ok(source.includes("const VERDICT_NOTE = 'Drop 판정은 Suricata 로그 기준 · Inline IPS 모드';"));
  assert.ok(!source.includes('Inline 차단 여부 확인 전') && !read('../src/lib/format.js').includes('Inline 설정 확인 필요'));
});

test('"차단 룰(미차단)" is left out of the KPI line and of the verdict legend while it is 0, and shown as soon as it is not', () => {
  assert.equal(page.verdictSub(0, 69), '경보만 69');
  assert.equal(page.verdictSub(3, 69), '차단 룰(미차단) 3 · 경보만 69');
  const three = [{action: 'Drop', count: 5}, {action: 'wDrop', count: 0}, {action: 'alert', count: 0}];
  assert.deepEqual(page.shownVerdicts(three).map(a => a.action), ['Drop', 'alert']);          // 0건이어도 경보만은 남는다
  assert.deepEqual(page.shownVerdicts([{action: 'wDrop', count: 2}]).map(a => a.action), ['wDrop']);
  assert.deepEqual(page.shownVerdicts(undefined), []);
  const hidden = renderToStaticMarkup(createElement(page.Kpis, {state: state(kpi(0, 69)), excludeSystem: true}));
  assert.match(hidden, /<small>경보만 69<\/small>/);
  assert.doesNotMatch(hidden, /차단 룰/);
  assert.match(renderToStaticMarkup(createElement(page.Kpis, {state: state(kpi(2, 69)), excludeSystem: true})), /<small>차단 룰\(미차단\) 2 · 경보만 69<\/small>/);
});

test('KPI cards: 공격 관련 이벤트 with the layer sum line, IPS 탐지', () => {
  const cards = renderToStaticMarkup(createElement(page.Kpis, {state: state(kpi(0, 69)), excludeSystem: true}));
  assert.match(cards, /<small>계층별 로그 합계 · FW 690 · IPS 745 · 웹 222<\/small>/);
  for (const title of ['공격 관련 이벤트', 'IPS 탐지', 'IPS Drop 판정', '활성 공격자 IP']) assert.ok(cards.includes(title), title);
  assert.match(cards, /<small>공격 관련 이벤트 출발지 · 선택 기간<\/small>/);
  assert.doesNotMatch(cards, /공격 시도|IDS/);
});

test('layers are numbered without a gap, and the header says what the numbers count', () => {
  const source = read('../src/pages/OverviewPage.jsx');
  assert.ok(source.includes("const LAYERS = [['L0', '공격 관련 이벤트'], ['L1', 'FW 통과 (포트포워딩)'], ['L2', 'Suricata 탐지 / Drop'], ['L3', 'Victim 웹 4xx·5xx (전체)']];"));
  assert.ok(source.includes("const LAYERS_UNIT = '단위: 로그 건수 · 요청 1건에 경보 여러 개';") && source.includes('{LAYERS_UNIT}</span>'));
  assert.ok(!source.includes('L0만 공격자 기준') && !/\bL4\b/.test(source));
  const map = read('../src/components/PathMap.jsx');
  assert.ok(map.includes('tag="L1" title="방화벽 · NAT"') && map.includes('tag="L2" drop={hasDrop} title="Suricata 내부 IPS"') && !map.includes('tag="L3"'));
});

test('other lines of the overview: IPS in the live log subtitle and the attacker rows, full type names in the distribution', () => {
  const source = read('../src/pages/OverviewPage.jsx');
  assert.ok(source.includes('subtitle="공격 관련(공격자 출발·IPS·Drop) · 최근 20건"'));
  assert.ok(source.includes('<span>IPS 탐지<b>{num(p.attack_events.ids)}</b></span>'));
  assert.ok(!source.includes('IDS 탐지') && !source.includes('공격 시도'));
  assert.ok(source.includes('label: s.label || s.type,') && !source.includes("split(' / ')"), 'the type list shows the names the trend legend shows');
});
