// 발표 캡처용 문구(12/2): 숫자를 만드는 산식은 그대로이고 화면의 말만 바뀐다.
import assert from 'node:assert/strict';
import {readdirSync, readFileSync} from 'node:fs';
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
  // 12/3 배치 개편: IPS 판정 분포 박스가 없어져 그 아래 줄(VERDICT_NOTE)도 없다.
  // 12/4 수치 칸 개편: IPS 탐지 칸의 툴팁(VERDICT_TIP)도 없다. 탐지 칸의 툴팁은 'Suricata IPS 경보 기준'(lib/kpiCells DETECT_TIP).
  assert.ok(!source.includes('VERDICT_TIP') && !source.includes('VERDICT_NOTE'));
  // 12/4 작은 글씨 시안 확정: '미차단' 설명이 '경보만 = Drop 판정 없이 기록만 남긴 경보(…)'로.
  // 12/5 지시: 탐지 칸은 IPS + 방화벽이고 툴팁은 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 제외). 이 중 경보만(차단 안 됨) n'.
  assert.ok(read('../src/lib/kpiCells.js').includes("export const DETECT_TIP = excludeSystem => `Suricata IPS 경보 + 방화벽 차단(외부 출발지, ${excludeSystem ? '잡음 제외' : '잡음 포함'})`;"));
  assert.ok(!source.includes('Inline 차단 여부 확인 전') && !read('../src/lib/format.js').includes('Inline 설정 확인 필요'));
});

test('"차단 룰(미차단)" is left out of the IPS card\'s line and bar while it is 0, and shown as soon as it is not', () => {
  // 12/3 수치 칸 개편: IPS Drop 판정 칸은 IPS 탐지 칸에 합쳐졌다(앞에는 verdictSub가 '경보만 69'만 적었다).
  // 12/4 수치 칸 개편: 판정 줄과 막대가 없어졌다. 탐지 칸은 'IPS · 미차단 n'(미차단 = 경보만), 차단 칸은 'Drop n · FW n'이고
  // 차단 룰(미차단)은 어느 칸에도 적지 않는다(팀장 정의: 미차단 = 경보만).
  const cells = data => renderToStaticMarkup(createElement(page.Kpis, {kpi: state(data), ai: state(null), mdr: state(null)}));
  // 12/4 작은 글씨 시안 확정: 탐지 칸 'Drop n · 경보만 n', 차단 칸 'IPS n + 방화벽 n'. 차단 룰(미차단)은 여전히 어느 칸에도 적지 않는다.
  // 12/5 지시: 탐지 칸은 'IPS n + 방화벽 n'(IPS = 경보 전부)이고 경보만 수는 툴팁에만 있다.
  assert.match(cells(kpi(0, 69)), /title="Suricata IPS 경보 \+ 방화벽 차단\(외부 출발지, 잡음 제외\)\. 이 중 경보만\(차단 안 됨\) 69"><strong class="countup">10<\/strong><span class="kpi-name">탐지<\/span><small><span>IPS 10 \+ 방화벽 0<\/span><\/small>/);
  assert.match(cells(kpi(3, 69)), /<small><span>IPS 694 \+ 방화벽 0<\/span><\/small>/);
  assert.doesNotMatch(cells(kpi(3, 69)), /차단 룰|kpi-bar/);
  assert.ok(!('verdictParts' in page) && !('verdictLine' in page));
});

test('KPI cards: IPS 탐지 with its verdict line, 활성 공격자 IP; no 공격 관련 이벤트, FW 차단 or IPS Drop 판정 card', () => {
  // 12/3 수치 칸 개편: 앞에는 다섯 칸이었고 첫 칸이 '계층별 로그 합계 · FW 690 · IPS 745(공격자 출발) · 웹 222'였다.
  // 12/4 수치 칸 개편: 칸은 탐지·차단·AI 위험 판정(12/5 이름)·단말 탐지(MDR) 넷이다(앞에는 IPS 탐지, 활성 공격자 IP).
  const cards = renderToStaticMarkup(createElement(page.Kpis, {kpi: state(kpi(0, 69)), ai: state(null), mdr: state(null)}));
  for (const title of ['탐지', '차단', 'AI 위험 판정', '단말 탐지(MDR)']) assert.ok(cards.includes(`<span class="kpi-name">${title}</span>`), title);
  for (const gone of ['IPS 탐지</span>', '활성 공격자 IP', '공격 관련 이벤트</span>', 'kpi-name">IPS Drop 판정', 'FW 차단', '계층별 로그 합계']) assert.ok(!cards.includes(gone), gone);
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

// ── 문구 2 ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('the last-search time is a full date and time in KST', async () => {
  const {fullStamp, NOT_COMPARABLE, deltaText} = await server.ssrLoadModule('/src/lib/format.js');
  assert.equal(fullStamp(Date.UTC(2026, 11, 2, 5, 57, 49) / 1000), '2026-12-02 14:57:49');
  assert.equal(fullStamp(Date.UTC(2026, 11, 1, 15, 0, 5) / 1000), '2026-12-02 00:00:05');     // 자정은 24시가 아니라 00시
  assert.equal(fullStamp(0), '—');
  assert.equal(deltaText({previous: 2, delta: 0, delta_pct: 0}).text, NOT_COMPARABLE);
  // 12/4: 날짜·시각은 갱신 묶음 시각의 툴팁(components/FilterBar RefreshGroup). 제목 아래 'FIVE_EYES · 마지막 검색 …' 줄은 없다.
  assert.ok(read('../src/components/FilterBar.jsx').includes('`${label} ${fullStamp(lastSearch)} · 누르면 새로고침`'));
});

test('no card has a "직전 기간 대비" line: a number, a name and one small line each', () => {
  // 12/3 수치 칸 개편: 앞에는 네 칸에 '직전 기간 비교 불가'가 있었고 활성 공격자 IP 칸만 그 줄을 숨겼다.
  // 12/4 수치 칸 개편: 칸은 넷이고 누르면 그 화면으로 가는 링크다(<a class="kpi">).
  const data = kpi(0, 69);
  for (const key of Object.keys(data.cards)) data.cards[key] = {...data.cards[key], previous: 2, delta: 0, delta_pct: 0};
  const cards = renderToStaticMarkup(createElement(page.Kpis, {kpi: state(data), ai: state(null), mdr: state(null)})).split('class="kpi"').slice(1);
  assert.equal(cards.length, 4);
  // 12/4 셋째 지시: 순서는 탐지, 차단, 단말 탐지(MDR), AI 위험 판정(12/5 이름).
  assert.match(cards[2], /단말 탐지\(MDR\)/);
  assert.match(cards[3], /AI 위험 판정/);
  for (const card of cards) {
    assert.doesNotMatch(card, /직전 기간|비교 불가|class="delta/);
    assert.equal((card.match(/<small/g) || []).length, 1);
    assert.doesNotMatch(card, /<svg/);
  }
});

test('path map caption, trend subtitle, the web row service and the excluded sourcetype line', async () => {
  assert.ok(read('../src/components/PathMap.jsx').includes('<span className="map-caption">pfSense · 방어 계층</span>'));
  const source = read('../src/pages/OverviewPage.jsx');
  // 12/3 배치 개편: 위협 추이와 유형별 분포가 '탐지 유형' 한 박스가 됐다(앞 제목 '위협 추이', 부제 '유형별 · 빈 구간은 0으로 표시').
  assert.ok(source.includes('<Panel title="탐지 유형" subtitle="빈 구간은 0으로 표시 · 경보 기준" className="split-panel">'));
  assert.ok(source.includes('{d.excluded_web.short_text || d.excluded_web.text}') && source.includes('d.excluded_web.reason].filter(Boolean)'));
  const {PortService} = await server.ssrLoadModule('/src/components/EventTable.jsx');
  const cell = row => renderToStaticMarkup(createElement(PortService, {row}));
  assert.equal(cell({index: 'fiveeyes_web'}), '<span class="mono">80</span><span class="muted"> http</span>');
  assert.equal(cell({index: 'fiveeyes_fw'}), '<span class="muted">—</span>');
  assert.equal(cell({index: 'fiveeyes_ids', n_dport: '443', service: 'https'}), '<span class="mono">443</span><span class="muted"> https</span>');
});

test('same-source AI records say "전체 n건 중 최근 20건" when there are more than the table shows', async () => {
  const {sourceShownText} = await server.ssrLoadModule('/src/lib/ml.js');
  assert.equal(sourceShownText(55, 20), '전체 55건 중 최근 20건');
  assert.equal(sourceShownText(7, 7), '최근 7행');
  assert.equal(sourceShownText(undefined, 0), '최근 0행');
  const {AiSourceView} = await server.ssrLoadModule('/src/components/AiSourceDialog.jsx');
  const recent = Array.from({length: 20}, (_, i) => ({event_key: 'k' + i, event_time: 1795400000 - i, request: 'GET /a', risk: 60, evidence: []}));
  const markup = renderToStaticMarkup(createElement(AiSourceView, {data: {counts: {suspect: 55}, recent}, meta: null, range: '7d'}));
  assert.match(markup, /요청 55건\(요청 단위 대조 아님\) · 전체 55건 중 최근 20건/);
});

// 8011 화면 확인에서 나온 것(12/2 밤): 남은 차트 머리말, AI 설명의 IPS, 좁은 폭에서의 줄바꿈.
test('every trend chart says "빈 구간은 0으로 표시", none keeps the short "빈 구간 0"', () => {
  assert.ok(read('../src/pages/DetectionsPage.jsx').includes('<Panel title="Suricata 탐지 추이" subtitle="빈 구간은 0으로 표시">'));
  assert.ok(read('../src/pages/FirewallPage.jsx').includes('<Panel title="방화벽 세션 추이" subtitle="누적 · 빈 구간은 0으로 표시">'));
  for (const name of ['OverviewPage', 'DetectionsPage', 'FirewallPage', 'WebPage', 'AttackersPage', 'IntroPage']) {
    assert.doesNotMatch(read(`../src/pages/${name}.jsx`), /빈 구간 0/, name);
  }
});

test('the AI notes and the ticket summary line say IPS; "Snort 경계 IDS" stays (the source name is "IPS(Suricata)" since 12/3)', async () => {
  const {footnote, labelInfo, sourceSummaryText} = await server.ssrLoadModule('/src/lib/ml.js');
  const {names, ENGINES} = await server.ssrLoadModule('/src/lib/format.js');
  assert.match(footnote(null)[1], /이 요청을 IPS가 잡았다는 뜻이 아닙니다\.$/);
  assert.match(labelInfo('suspect_paired', null, {ids: {count: 2}}).tip, /이 요청을 IPS가 잡았는지는 알 수 없음/);
  assert.match(sourceSummaryText(1, null, 'ticket'), /\(IPS 근거 시각 ±\d+초, 요청 단위 대조 아님\)$/);
  assert.doesNotMatch(read('../src/lib/ml.js'), /IDS가 잡았|IDS 근거 시각/);
  assert.equal(names.fiveeyes_ids, 'IPS(Suricata)');
  assert.equal(ENGINES.snort[0], 'Snort 경계 IDS');
});

test('the layer heading keeps its title on one line and lets the unit note drop below it; a KPI note is one line', () => {
  const css = read('../src/style.css');
  const rule = selector => css.split('\n').filter(line => line.startsWith(selector + ' {'));
  const head = rule('.inner-head');
  assert.equal(head.length, 1);
  assert.match(head[0], /display: flex;/);
  assert.match(head[0], /flex-wrap: wrap;/);
  assert.deepEqual(rule('.inner-head > b'), ['.inner-head > b { flex: none; white-space: nowrap; }']);
  // 12/3 수치 칸 개편: 보조 문구는 한 줄이다(앞에는 낱말 사이에서 줄을 바꿨다: word-break: keep-all).
  const small = rule('.kpi small');
  assert.equal(small.length, 1);
  assert.match(small[0], /white-space: nowrap;/);
  assert.match(small[0], /text-overflow: ellipsis;/);
  assert.ok(read('../src/pages/OverviewPage.jsx').includes('<div className="inner-head"><b>계층별 도달</b><span className="muted" title={layersNote}>{LAYERS_UNIT}</span></div>'));
});

// 남은 'IDS' 문구를 IPS로(12/2 밤): 화면에 IDS로 남는 것은 인덱스 이름 'IDS/IPS'와 'Snort 경계 IDS'뿐이다.
test('the AI badges and the data quality line say IPS', async () => {
  const {labelInfo, SCORE_LABEL_TEXT} = await server.ssrLoadModule('/src/lib/ml.js');
  assert.equal(labelInfo('suspect_pending', null).text, 'IPS 확인 중');
  assert.equal(labelInfo('suspect_unknown', null).text, 'IPS 확인 불가');
  assert.equal(SCORE_LABEL_TEXT.suspect_pending, 'IPS 확인 중');
  assert.equal(SCORE_LABEL_TEXT.suspect_unknown, 'IPS 확인 불가');
  assert.ok(read('../src/pages/OverviewPage.jsx').includes('<b>IPS 엔진 알림(시작·정지)</b>'));
});

test('no screen text keeps "IDS" in front of Korean words; only "IDS/IPS" and "Snort 경계 IDS" stay', () => {
  const root = new URL('../src/', import.meta.url);
  const files = readdirSync(root, {recursive: true}).filter(name => /\.(js|jsx)$/.test(name));
  assert.ok(files.length > 40);
  const comment = line => /^\s*(\/\/|\/?\*)/.test(line);
  const left = [];
  for (const name of files) {
    readFileSync(new URL(name, root), 'utf8').split('\n').forEach((line, i) => {
      if (!comment(line) && /IDS ?[가-힣]|[가-힣·] ?IDS/.test(line)) left.push(`${name}:${i + 1}`);
    });
  }
  assert.deepEqual(left, ['lib/format.js:22']);                  // ENGINES.snort 'Snort 경계 IDS'
});
