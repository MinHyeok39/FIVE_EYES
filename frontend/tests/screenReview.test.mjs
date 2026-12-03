// 화면 점검 지적 반영(2026-12-03), 항목별 시험.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {RULE_NAME_MISSING, display, idsGapNote, replyBlockShort, replyBlockTip, ruleName} from '../src/lib/format.js';
import {FIREWALL_PATH, MENU, screenNote} from '../src/lib/menu.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

let server, overview, ConsoleLayout;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  overview = await server.ssrLoadModule('/src/pages/OverviewPage.jsx');
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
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
  assert.match(page, /<td className=\{r\.name \? 'ellipsis-cell' : 'muted'\} title=\{r\.name \|\| undefined\}>\{ruleName\(r\.name\)\}<\/td>/);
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
