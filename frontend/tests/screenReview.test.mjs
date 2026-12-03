// 화면 점검 지적 반영(2026-12-03), 항목별 시험.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {RULE_NAME_MISSING, clock, display, idsGapNote, names, replyBlockShort, replyBlockTip, ruleName, ruleTip} from '../src/lib/format.js';
import {FIREWALL_PATH, MENU, screenNote} from '../src/lib/menu.js';
import {CANDIDATE_NOTE} from '../src/lib/ml.js';
import {certMissingText} from '../src/lib/tickets.js';
import {outlineKey, stackOutlines} from '../src/lib/consoleCharts.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

let server, overview, ConsoleLayout, aiPanel;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  overview = await server.ssrLoadModule('/src/pages/OverviewPage.jsx');
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
  aiPanel = await server.ssrLoadModule('/src/components/AiPanel.jsx');
});
const layout = pathname => renderToStaticMarkup(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname, search: '', onLogout: () => {}}));
after(() => server.close());

// ── 2. 메인 KPI ────────────────────────────────────────────────────────────────────────────────────────────────────
const card = (value, extra = {}) => ({value, previous: 50, delta: value - 50, delta_pct: 10, basis: '기준', ...extra});
const kpiData = (attack = {}, block = {}) => ({
  cards: {
    attack_attempts: card(1657, {by_layer: {fw: 690, ids: 745, web: 222}, ...attack}), ids_detections: card(763), ips_drop_verdict: card(694),
    fw_block: card(2104, block), active_attacker_ips: card(2),
  },
  suricata_actions: [{action: 'Drop', count: 694}, {action: 'wDrop', count: 0}, {action: 'alert', count: 69}], excluded_system_events: 1402,
});
const kpis = (data, excludeSystem = true) => renderToStaticMarkup(createElement(overview.Kpis, {state: {data, error: '', loading: false}, excludeSystem}));
const cardsOf = markup => markup.split('<article class="kpi"').slice(1);

test('2: the gap between the attack card\'s IPS part and the IPS card is one tooltip line', () => {
  assert.equal(idsGapNote({total: 763, attacker: 745, nat_unknown: 0, victim: 18, other: 0}),
    'IPS 745건은 공격자 출발 경보만 센 값. IPS 탐지 카드 763건과의 차이 18건: 출발지 불명(NAT) 0 · Victim 응답 18');
  assert.equal(idsGapNote({total: 1770, attacker: 1745, nat_unknown: 4, victim: 18, other: 3}),
    'IPS 1,745건은 공격자 출발 경보만 센 값. IPS 탐지 카드 1,770건과의 차이 25건: 출발지 불명(NAT) 4 · Victim 응답 18 · 기타 출발지 3');
  assert.equal(idsGapNote(undefined), '');
});

test('2: the attack card marks its IPS part "공격자 출발" and keeps the gap in its tooltip', () => {
  const [attack] = cardsOf(kpis(kpiData({ids_sources: {total: 763, attacker: 745, nat_unknown: 0, victim: 18, other: 0}})));
  assert.match(attack, /<small>계층별 로그 합계 · FW 690 · IPS 745\(공격자 출발\) · 웹 222<\/small>/);
  assert.match(attack, /^ title="기준\nIPS 745건은 공격자 출발 경보만 센 값\. IPS 탐지 카드 763건과의 차이 18건: 출발지 불명\(NAT\) 0 · Victim 응답 18"/);
  // 앞 버전 서버(ids_sources 없음)의 응답: 표시는 그대로 붙고 툴팁은 기준 문구뿐이다.
  const [old] = cardsOf(kpis(kpiData()));
  assert.match(old, /^ title="기준">/);
  assert.match(old, /IPS 745\(공격자 출발\)/);
});

test('2: the FW block card says how many of its blocks are blocked replies, in the firewall screen\'s words', () => {
  assert.equal(replyBlockShort(156), '이 중 응답 패킷 차단 156건');
  assert.equal(replyBlockTip(1156), '이 중 응답 패킷 차단 1,156건: 상태 없는 응답이며 공격 요청 차단이 아님(방화벽 화면과 같은 기준)');
  for (const none of [0, undefined, null]) assert.equal(replyBlockShort(none) + replyBlockTip(none), '');
  const withReplies = cardsOf(kpis(kpiData({}, {reply_blocks: 156})))[3];
  assert.match(withReplies, /<small>이 중 응답 패킷 차단 156건 · 제외된 시스템 이벤트 1,402건<\/small>/);
  assert.match(withReplies, /^ title="기준\n이 중 응답 패킷 차단 156건: 상태 없는 응답이며 공격 요청 차단이 아님\(방화벽 화면과 같은 기준\)"/);
  assert.match(cardsOf(kpis(kpiData({}, {reply_blocks: 156}), false))[3], /<small>이 중 응답 패킷 차단 156건 · 시스템 트래픽 포함<\/small>/);
  // 응답 패킷 차단이 없으면(0건, 또는 앞 버전 서버) 문구는 앞과 같다.
  for (const block of [{reply_blocks: 0}, {}]) {
    const plain = cardsOf(kpis(kpiData({}, block)))[3];
    assert.match(plain, /<small>제외된 시스템 이벤트 1,402건<\/small>/);
    assert.match(plain, /^ title="기준">/);
  }
});

// ── 3. 방화벽 화면 ─────────────────────────────────────────────────────────────────────────────────────────────────
test('3: the firewall screen says under its title which firewall it shows; its menu name and title stay', () => {
  assert.equal(FIREWALL_PATH, '/console/firewall');
  assert.equal(screenNote(FIREWALL_PATH), 'FW1(외부) 방화벽 로그 기준');
  assert.deepEqual(MENU.find(([path]) => path === FIREWALL_PATH), ['/console/firewall', '방화벽', '방화벽']);
  const page = layout(FIREWALL_PATH);
  assert.equal(page.split('<p class="screen-note">FW1(외부) 방화벽 로그 기준</p>').length, 2, 'the note is there once');
  assert.match(page, /<h1>방화벽<\/h1>/);
});

test('3: the port ranking says that blocked replies are left out; a rule without a name says so', () => {
  const page = read('../src/pages/FirewallPage.jsx');
  assert.match(page, /<Panel title="Top 목적지 포트·서비스" subtitle="응답 패킷 차단 제외">/);
  assert.match(page, /<thead><tr><th>Tracker<\/th><th>규칙 이름<\/th><th className="right">건수<\/th><\/tr><\/thead>/);
  assert.match(page, /<td className=\{r\.name \? 'ellipsis-cell' : 'muted'\} title=\{ruleTip\(r\)\}>\{ruleName\(r\.name\)\}<\/td>/);
  // 툴팁: 이름, 그리고 설정에 pfSense 원래 설명이 있으면 그것도. 앞 버전 서버의 응답(description 없음)은 이름만.
  assert.equal(ruleTip({name: '차단 · 기본 차단(들어오는 방향)', description: 'Default deny rule IPv4'}), '차단 · 기본 차단(들어오는 방향) · pfSense: Default deny rule IPv4');
  assert.equal(ruleTip({name: '허용 · 공격자 → FW1 WAN ICMP', description: null}), '허용 · 공격자 → FW1 WAN ICMP');
  assert.equal(ruleTip({name: '허용 · 공격자 → FW1 WAN ICMP'}), '허용 · 공격자 → FW1 WAN ICMP');
  assert.equal(ruleTip({name: null, description: 'Default deny rule IPv4'}), 'pfSense: Default deny rule IPv4');
  assert.equal(ruleTip({name: null, description: null}), undefined);
  assert.equal(RULE_NAME_MISSING, '이름 미등록');
  assert.equal(ruleName('WAN 기본 차단'), 'WAN 기본 차단');
  for (const none of [undefined, null, '']) assert.equal(ruleName(none), '이름 미등록');
});

// ── 4. 웹 화면 ─────────────────────────────────────────────────────────────────────────────────────────────────────
test('4: a request line that was only a line break reads "빈 요청줄" in the method columns; other values are as they were', () => {
  assert.equal(display('\\n'), '빈 요청줄');          // 접근 로그의 값은 역슬래시와 n 두 글자다
  assert.equal(display('\n'), '\n');                  // 진짜 줄바꿈 문자는 아니다
  assert.deepEqual(['GET', 'OPTIONS', '-', 'unknown', 'unparsed', '404'].map(display), ['GET', 'OPTIONS', '미파싱', '미상', '미파싱', '404']);
  assert.match(read('../src/pages/WebPage.jsx'), /\{d\.methods\.map\(m => <th key=\{m\} className="right">\{display\(m\)\}<\/th>\)\}/);
});

// ── 5. 이벤트 화면 소스 선택 ───────────────────────────────────────────────────────────────────────────────────────
test('5: the events screen\'s source list says "IPS(Suricata)"; the values it sends and the other two names stay', () => {
  assert.deepEqual(names, {fiveeyes_fw: 'pfSense 방화벽', fiveeyes_ids: 'IPS(Suricata)', fiveeyes_web: 'Apache 웹'});
  const page = read('../src/pages/EventsPage.jsx');
  assert.match(page, /<option value="all">모든 소스<\/option>\n\s*\{Object\.entries\(names\)\.map\(\(\[k, v\]\) => <option key=\{k\} value=\{k\}>\{v\}<\/option>\)\}/);
});

// ── 6. 탐지 개선 후보 설명 ─────────────────────────────────────────────────────────────────────────────────────────
test('6: the candidates screen says which tickets its rows come from', () => {
  assert.equal(CANDIDATE_NOTE, 'AI 미탐 의심 티켓 중 사람이 판정한 것에서 자동으로 모입니다. 이 목록은 전달용이며 학습에 자동으로 쓰지 않습니다.');
});

// ── 7. CERT 이관 현황 ──────────────────────────────────────────────────────────────────────────────────────────────
test('7: a finished row with no receipt or reply on record says "기록 없음"; a row still open keeps "대기"', () => {
  assert.equal(certMissingText('closed'), '기록 없음');
  for (const stage of ['ack_wait', 'acked', 'replied', undefined]) assert.equal(certMissingText(stage), '대기');
  const page = read('../src/pages/EscalationsPage.jsx');
  assert.equal(page.split('<span className="muted">{certMissingText(row.stage)}</span>').length, 3, 'both cells');
  assert.ok(!page.includes('<span className="muted">대기</span>'));
});

// ── 9. 티켓 AI 패널의 IPS 경보 칸 ──────────────────────────────────────────────────────────────────────────────────
test('9: the IPS column says when it was looked up, not a bare time in brackets', () => {
  assert.equal(clock(1795568522), '10:02:02');
  assert.equal(clock(0), '—');
  const at = '2026-11-25T10:02:00+09:00';
  assert.equal(aiPanel.idsCell({ids_state: 'none', ids_checked_at: at}), '없음 · 10:02:00 조회');
  assert.equal(aiPanel.idsCell({ids_state: 'found', ids_count: 3, ids_checked_at: at}), '있음 3건 · 10:02:00 조회');
  assert.equal(aiPanel.idsCell({ids_state: 'unknown', ids_checked_at: at}), '확인 불가 · 10:02:00 조회');
  assert.equal(aiPanel.idsCell({ids_state: 'none'}), '없음');
  assert.equal(aiPanel.idsCell({ids_state: 'none', ids_checked_at: '2026-11-25T00:00:05+09:00'}), '없음 · 00:00:05 조회');
});

// ── 8. 누적 영역 차트 ──────────────────────────────────────────────────────────────────────────────────────────────
const line = (rows, keys, key) => stackOutlines(rows, keys).map(r => r[outlineKey(key)]);
const table = columns => columns[Object.keys(columns)[0]].map((_, i) => Object.fromEntries([['t', i * 300], ...Object.entries(columns).map(([k, v]) => [k, v[i]])]));

test('8: a series that is 0 draws no line on the series under it; where it has a thickness the line is the stack\'s top', () => {
  const rows = table({pass: [4, 4, 0, 0, 2, 2, 2, 2], block: [0, 0, 0, 3, 0, 0, 0, 0]});
  // 첫 계열은 축 위에 있으므로(다른 계열 위가 아니므로) 선이 끝까지 있다: 빈 구간은 0으로 보인다.
  assert.deepEqual(line(rows, ['pass', 'block'], 'pass'), [4, 4, 0, 0, 2, 2, 2, 2]);
  // 둘째 계열은 값이 있는 칸과 그 양옆(면이 0으로 좁아지는 칸)에만 선이 있다. 높이는 그 칸까지 쌓인 값이다.
  assert.deepEqual(line(rows, ['pass', 'block'], 'block'), [null, null, 0, 3, 2, null, null, null]);
  assert.deepEqual(stackOutlines([], ['pass', 'block']), []);
});

test('8: a series that is 0 all the way has no line at all; one that is never 0 has all of it; ends and string counts are read', () => {
  const rows = table({fw: [5, 5, 5, 5], ids: [0, 0, 0, 0], web: [1, 2, 3, 4]});
  assert.deepEqual(line(rows, ['fw', 'ids', 'web'], 'ids'), [null, null, null, null]);
  assert.deepEqual(line(rows, ['fw', 'ids', 'web'], 'web'), [6, 7, 8, 9]);
  const ends = table({pass: ['2', '0', '0', '0', '0'], block: ['7', '0', '0', '0', '1']});
  assert.deepEqual(line(ends, ['pass', 'block'], 'block'), [9, 0, null, 0, 1]);
  // 값이 없는 칸(undefined)은 0으로 읽는다.
  assert.deepEqual(line([{t: 0, a: 1}, {t: 1, a: 1, b: 2}, {t: 2, a: 1}, {t: 3, a: 1}], ['a', 'b'], 'b'), [1, 3, 1, null]);
});

test('8: the stacked areas are fills, and the lines stay out of the stack, the tooltip and the hover dots', () => {
  const chart = read('../src/components/Charts.jsx');
  const area = /export function StackedArea[\s\S]*?\n}\n/.exec(chart)[0];
  assert.match(area, /<Area key=\{key\} name=\{label\} dataKey=\{key\} stackId="a" type="linear" stroke="none" fill=\{color\} fillOpacity=\{\.45\} dot=\{false\} isAnimationActive=\{false\} \/>/);
  assert.match(area, /<Area key=\{outlineKey\(key\)\} dataKey=\{outlineKey\(key\)\} type="linear" stroke=\{color\} strokeWidth=\{1\} fill="none" connectNulls=\{false\} dot=\{false\} activeDot=\{false\} legendType="none" tooltipType="none" isAnimationActive=\{false\} \/>/);
  assert.equal(area.split('stackId=').length, 2, 'only the fills are stacked');
  // 세 화면이 같은 컴포넌트를 쓴다: 인트로의 두 추이, 방화벽 화면의 세션 추이(탐지 화면의 엔진별 추이도).
  assert.ok(read('../src/pages/IntroPage.jsx').includes('{drawn && <StackedArea trend={pick(state.data)} series={series} height="100%" />}'));
  assert.ok(read('../src/pages/FirewallPage.jsx').includes("<StackedArea trend={d.firewall} series={[['pass', 'pass', CHART.pass], ['block', 'block', CHART.block]]}"));
});
