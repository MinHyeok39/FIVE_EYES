// 2026-12-03: the attackers screen says, in one line under its title, what its list of attackers is — the attack machines
// registered for the scenario — and where every other source goes. Words on the screen only: the menu name, the screen's
// title and the filter's name '공격자' are as they were, and no other screen has such a line.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {AI_MENU, ATTACKERS_PATH, FIREWALL_PATH, MENU, SCREEN_NOTES, screenNote} from '../src/lib/menu.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const NOTE = '시나리오에 등록한 공격 장비(Artex 자동, Kali 수동) 기준 · 등록되지 않은 출발지는 기타';

test('the attackers screen has the note, word for word; no other address has one', () => {
  assert.equal(ATTACKERS_PATH, '/console/attackers');
  assert.equal(screenNote(ATTACKERS_PATH), NOTE);
  // 12/3 화면 점검: 방화벽 화면에도 한 줄이 생겼다(tests/screenReview.test.mjs).
  // 12/4 둘째 지시: Dashboard도 다른 화면처럼 제목 줄을 갖고, 그 설명 줄이 생겼다. 그 밖의 주소에는 없다.
  assert.deepEqual(SCREEN_NOTES, {'/console': '공격 경로·탐지·차단 현황 · 선택 기간 기준', '/console/attackers': NOTE, '/console/firewall': 'FW1(외부) 방화벽 로그 기준'});
  for (const [path] of [...MENU, AI_MENU]) if (!['/console', ATTACKERS_PATH, FIREWALL_PATH].includes(path)) assert.equal(screenNote(path), '', path);
  for (const path of ['/console/attackers/', '/console/nowhere', '', 'constructor', 'toString']) assert.equal(screenNote(path), '', path);
});

test('the names stay: the menu item, the screen\'s title and the filter are 공격자', () => {
  assert.deepEqual(MENU.find(([path]) => path === ATTACKERS_PATH), ['/console/attackers', '공격자', '공격자']);
  const filters = read('../src/components/FilterBar.jsx');
  // 12/4 상단 바 개편: 필터 칩 줄이 없어졌다(공격자 칩 '공격자 …'도). 고른 공격자는 공격자 선택 칸이 그대로 보여 준다.
  assert.ok(!filters.includes('className="chips"'));
  assert.match(filters, /<label className="field attacker-field">\n\s*공격자\n/);
});

let server, ConsoleLayout;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
});
after(() => server.close());
const layout = pathname => renderToStaticMarkup(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname, search: '', onLogout: () => {}}));

test('on the screen: one line at the foot of the title band, under the title row; the title is still 공격자', () => {
  const page = layout(ATTACKERS_PATH);
  assert.equal(page.split(`<p class="screen-note">${NOTE}</p>`).length, 2, 'the note is there once');
  // 12/4 상단 바 개편: 마지막 검색·자동 갱신은 필터 줄의 갱신 묶음으로 옮겨, 제목 아래 줄은 'FIVE_EYES'만이다.
  // 12/4 둘째 지시: 그 'FIVE_EYES' 줄도 없다. 제목 다음은 곧 필터 줄이고, 설명 줄은 그대로다.
  assert.match(page, /<h1>공격자<\/h1><\/div><div class="filters">/);
  assert.match(page, /<\/div><p class="screen-note">[^<]+<\/p><\/div>/, 'after the title row, the last thing in the band');
  for (const path of ['/console/detections', '/console/web', '/console/events', '/console/mdr', '/console/tickets', '/console/escalations']) {  // 12/4: '/console'은 이제 설명 줄이 있다
    assert.ok(!layout(path).includes('screen-note'), path);
  }
  // it reads like the subline above it, and it comes in with the rest of the band (styles/motion.css: every child of the band but the title row)
  // 12/3 글자 크기: 12px는 단계 변수가 됐다(콘솔에서 14px).
  assert.match(read('../src/style.css'), /^\.screen-note \{ margin: 4px 0 0; color: var\(--text-2\); font-size: var\(--fs-12\); \}$/m);
  assert.match(read('../src/styles/motion.css'), /main\[data-route-motion="enter"\] \.console-head > :not\(\.title-row\) \{ animation: head-in /);
  // 12/3 상단 바 개편: 제목 띠는 Dashboard가 아닐 때만 그린다(닫는 줄이 '</div>'에서 '</div>}'로).
  // 12/4 둘째 지시: 제목 띠는 Dashboard에도 있다(닫는 줄이 다시 '</div>').
  assert.match(read('../src/components/ConsoleLayout.jsx'), /\{note && <p className="screen-note">\{note\}<\/p>\}\n\s*<\/div>\n\s*\{mode === 'demo'/);
});
