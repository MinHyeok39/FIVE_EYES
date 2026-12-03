// 메인 대시보드 배치 개편과 콘솔 공통 수정(2026-12-03), 항목별 시험.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {EXTERNAL_GROUP} from '../src/lib/externalTools.js';
import {DAILY_REPORT, MENU_GROUPS, TICKETS_PATH, ESCALATIONS_PATH} from '../src/lib/menu.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

let server, Sidebar, ConsoleLayout;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
});
after(() => server.close());
const sidebar = props => renderToStaticMarkup(createElement(Sidebar, {pathname: '/console', query: '', pin: {pinned: false, canPin: false, toggle() {}}, external: {}, ...props}));
const layout = (pathname, search = '') => renderToStaticMarkup(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname, search, onLogout: () => {}}));

// ── 5. 사이드바 묶음 이름 ──────────────────────────────────────────────────────────────────────────────────────────
test('5: the group of outside tools is named 바로가기, in its title and in its name for a screen reader', () => {
  assert.equal(EXTERNAL_GROUP, '바로가기');
  const page = sidebar({external: {splunk: 'https://splunk.example:8000'}});
  assert.match(page, /<div class="nav-external" role="group" aria-label="바로가기"><span class="nav-group-title" aria-hidden="true"><span class="nav-more">바로가기<\/span><\/span>/);
  assert.ok(!page.includes('외부 도구'));
});

// ── 4. 일일 보고서 위치 ────────────────────────────────────────────────────────────────────────────────────────────
test('4: 일일 보고서 is the last item of the group that holds the tickets and the escalations', () => {
  assert.deepEqual(DAILY_REPORT, {group: '대응', label: '일일 보고서'});
  assert.deepEqual(MENU_GROUPS.find(([title]) => title === DAILY_REPORT.group)[1], [TICKETS_PATH, ESCALATIONS_PATH]);
  const page = sidebar({onDailyReport() {}});
  const group = /<div class="nav-group" role="group" aria-label="대응">(.*?)<\/div>/s.exec(page)[1];
  assert.match(group, /CERT 이관<\/span><\/a><button type="button" class="nav-item nav-action" aria-haspopup="dialog" title="일일 보고서"><svg[^>]*>.*?<\/svg><span class="nav-label nav-more">일일 보고서<\/span><\/button>$/s);
  assert.equal(page.split('일일 보고서</span>').length, 2, 'once, in that group only');
  assert.ok(!sidebar({}).includes('일일 보고서'), 'not drawn without something to open');
});

test('4: it is a button, not a screen: never the chosen item, and the same row as a link', () => {
  const page = sidebar({onDailyReport() {}, pathname: '/console/tickets'});
  assert.equal(page.split('aria-current="page"').length, 2, 'the tickets item alone is chosen');
  assert.match(read('../src/styles/shell.css'), /^button\.nav-item \{ width: 100%; min-height: 0; gap: 0; justify-content: flex-start; padding: 0; border: 0; border-radius: 0; background: transparent; text-align: left; \}$/m);
});

test('4: every screen has it in the sidebar; the filter row has no report button any more', () => {
  for (const path of ['/console', '/console/attackers', '/console/web', '/console/tickets', '/console/escalations', '/console/mdr']) {
    assert.equal(layout(path).split('<span class="nav-label nav-more">일일 보고서</span></button>').length, 2, path);
  }
  const source = read('../src/components/ConsoleLayout.jsx');
  assert.ok(!source.includes('extra={pathname === DASHBOARD_PATH && <button'));
  assert.match(source, /onDailyReport=\{openDaily\} dailyRef=\{dailyButton\}/);
  assert.match(source, /const closeDaily = useCallback\(\(\) => \{ setDailyOpen\(false\); dailyButton\.current\?\.focus\(\); \}, \[\]\);/);
});
