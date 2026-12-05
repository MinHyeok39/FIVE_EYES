// Daily report window: date rules, request body, menu keys, and the rendered markup (vite reads the JSX, react-dom renders it).
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync, readdirSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {COMMENT_MAX, changeDay, dailyBody, dailyFileName, dailyPreviewUrl, dateProblem, failedTables, kstDate, reportDates, shiftDate} from '../src/lib/dailyReport.js';
import {REPORT_FORMATS, menuKey} from '../src/lib/tickets.js';

let server, ReportMenu, Dialog, ConsoleContext, ConsoleLayout;

before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ReportMenu = (await server.ssrLoadModule('/src/components/ReportMenu.jsx')).default;
  Dialog = await server.ssrLoadModule('/src/components/DailyReportDialog.jsx');
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
});
after(() => server.close());

const html = element => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}}, element));

test('report days are KST days whatever the browser zone', () => {
  // 2026-11-07 15:30 UTC is 11-08 00:30 KST.
  assert.deepEqual(reportDates(Date.parse('2026-11-07T15:30:00Z')), {today: '2026-11-08', yesterday: '2026-11-07', min: '2026-10-11', max: '2026-11-08'});
  assert.equal(kstDate(Date.parse('2026-11-07T14:59:59Z')), '2026-11-07');
  assert.equal(shiftDate('2026-11-01', -1), '2026-10-31');
});

test('a day outside what the server accepts is named before any request', () => {
  const dates = reportDates(Date.parse('2026-11-10T03:00:00Z'));
  assert.equal(dateProblem('2026-11-09', dates), '');
  assert.equal(dateProblem('2026-11-10', dates), '');
  assert.match(dateProblem('2026-11-11', dates), /미래/);
  assert.match(dateProblem('2026-10-12', dates), /2026-10-13 이후/);
  assert.equal(dateProblem('', dates), '날짜를 고르세요');
  assert.equal(dateProblem('2026-13-40', dates), '날짜를 고르세요');
});

test('today sends the preview window back; a past day does not', () => {
  const today = {date: '2026-11-10', today: true, as_of: 1794280000};
  assert.deepEqual(dailyBody('2026-11-10', 'pdf', '메모', today), {date: '2026-11-10', format: 'pdf', comment: '메모', as_of: 1794280000});
  assert.deepEqual(dailyBody('2026-11-09', 'md', '', {date: '2026-11-09', today: false, as_of: 1794200000}), {date: '2026-11-09', format: 'md', comment: ''});
  assert.equal(dailyBody('2026-11-09', 'md', '', today).as_of, undefined);
});

test('a new day clears the comment; the same day keeps it', () => {
  const draft = {day: '2026-11-07', comment: '11/07 특이사항'};
  assert.deepEqual(changeDay(draft, '2026-11-06'), {day: '2026-11-06', comment: ''});
  assert.equal(changeDay(draft, '2026-11-07'), draft);
  assert.deepEqual(changeDay(draft, ''), {day: '', comment: ''});
});

test('names, urls and the failed tables line', () => {
  assert.equal(dailyFileName('2026-11-06', 'md'), 'FIVE_EYES-일일관제보고서-2026-11-06.md');
  assert.equal(dailyPreviewUrl('2026-11-06'), '/api/reports/daily?date=2026-11-06');
  assert.equal(failedTables({failed: ['1-2. 탐지·웹', '2-1. 공격 출발지 IP']}), '조회 실패한 표: 1-2. 탐지·웹, 2-1. 공격 출발지 IP. 파일에도 "조회 실패"로 표시됩니다.');
  assert.equal(failedTables({failed: []}), '');
  assert.equal(COMMENT_MAX, 2000);
});

test('menu keys: arrows open and wrap, Escape closes only an open menu', () => {
  assert.deepEqual(menuKey('ArrowDown', false, -1, 2), {open: true});
  assert.deepEqual(menuKey('ArrowDown', true, 1, 2), {focus: 0});
  assert.deepEqual(menuKey('ArrowUp', true, 0, 2), {focus: 1});
  assert.deepEqual(menuKey('Escape', true, 0, 2), {close: true});
  assert.equal(menuKey('Escape', false, -1, 2), null);
  assert.equal(menuKey('Enter', true, 0, 2), null);
});

test('escalation report menu keeps its names and failure texts', () => {
  const page = html(createElement(ReportMenu, {ticketId: 'FE-20261106-002'}));
  // 12/5 팀장 지시: 티켓 보고서 이름 '이관 보고서' → '침해사고 보고서'(버튼·읽어 주기 이름·메뉴 이름).
  assert.ok(page.includes('aria-label="FE-20261106-002 침해사고 보고서"') && page.includes('침해사고 보고서 ▾') && !page.includes('disabled'));
  assert.ok(html(createElement(ReportMenu, {ticketId: 'FE-1', label: '보고서', floating: true})).includes('보고서 ▾'));
  assert.deepEqual(REPORT_FORMATS.map(f => [f.id, f.label, f.failure]), [
    ['md', 'Markdown (.md)', 'Markdown 생성 실패 — 다시 시도해 주세요'], ['pdf', 'PDF (.pdf)', 'PDF 생성 실패 — Markdown으로 받아 주세요']]);
});

test('report menu: each format has a line icon of the console\'s icon set, and no source file carries an emoji', () => {
  const src = new URL('../src/', import.meta.url);
  const menu = readFileSync(new URL('components/ReportMenu.jsx', src), 'utf8');
  assert.match(menu, /import \{Download, FilePen, FileText\} from 'lucide-react';/);
  const icons = [.../(\w+): (\w+)/g[Symbol.matchAll](/const FORMAT_ICONS = \{([^}]*)\};/.exec(menu)[1])].map(m => [m[1], m[2]]);
  assert.deepEqual(icons, [['md', 'FilePen'], ['pdf', 'FileText']]);
  assert.deepEqual(icons.map(([id]) => id), REPORT_FORMATS.map(f => f.id), 'an icon for every format');
  assert.match(menu, /<Icon size=\{14\} strokeWidth=\{1\.5\} aria-hidden="true" \/>/);
  assert.deepEqual(REPORT_FORMATS.map(f => Object.keys(f)), [['id', 'label', 'failure'], ['id', 'label', 'failure']], 'the list holds no picture of its own');
  const files = readdirSync(src, {recursive: true}).filter(name => /\.(jsx?|css)$/.test(name));
  assert.ok(files.length > 60, `${files.length} source files read`);
  for (const name of files) assert.ok(!/[\u{1F000}-\u{1FAFF}]/u.test(readFileSync(new URL(name, src), 'utf8')), `${name}: an emoji`);
});

test('the daily report menu has its own names and waits for the preview', () => {
  const page = html(createElement(ReportMenu, {label: '다운로드', name: '일일 보고서 다운로드', menuName: '일일 보고서 형식', disabled: true, download: async () => {}}));
  assert.ok(page.includes('aria-label="일일 보고서 다운로드"') && page.includes('disabled=""') && page.includes('다운로드 ▾'));
});

const report = {
  id: 'DR-20261107', date: '2026-11-07', today: false, as_of: 1794063600, failed: ['2-2. 탐지 시그니처'],
  header: [['대상일', '2026-11-07 (토)'], ['집계 범위', '2026-11-07 00:00:00 ~ 23:59:59 (KST)'], ['생성 시각', '2026-11-10 14:00:00 (KST)']],
  collection: {lines: [{level: 'info', text: '가동 구간 09:17:53 ~ 17:41:46'}, {level: 'warning', text: '수집 공백 10:00:18 ~ 11:24:27(84.2분)'}],
               devices: {caption: null, headers: ['장비', '수신 건수', '파싱률', '마지막 수신·경보'], rows: [['방화벽(pfSense)', '5,773', '100.0%', '17:41:46']]}},
  sections: [
    {id: 'fw', chapter: '1. 이벤트 발생 건수', title: '1-1. 방화벽', failed: null, notes: ['잡음 제외 전 총 5,773건 중 3,086건 제외'], text: ['당일 방화벽 차단은 156건이다.'],
     tables: [{caption: null, headers: ['항목', '전일', '당일', '증감(건)', '증감률'], rows: [['차단(block)', '58', '156', '+98', '+169.0%']]}]},
    {id: 'top_signatures', chapter: '2. Top 5', title: '2-2. 탐지 시그니처', failed: '조회 실패(Splunk search HTTP 500)', notes: [], text: [], tables: []},
    {id: 'tickets', chapter: '3. 티켓 현황', title: '3. 티켓 현황', failed: null, notes: [], text: [],
     tables: [{caption: '대상일 티켓 목록 (1건)', headers: ['ID', '제목'], rows: [['FE-20261107-001', '<b>제목</b>']]}]},
  ],
};

test('the preview shows every part as text', () => {
  const page = renderToStaticMarkup(createElement(Dialog.ReportPreview, {report}));
  for (const part of ['<h3>1. 이벤트 발생 건수</h3>', '<h4>1-1. 방화벽</h4>', '<h3>2. Top 5</h3>', '<h3>3. 티켓 현황</h3>', '<h5>대상일 티켓 목록 (1건)</h5>',
                      '<li class="warning"><b>경고</b> 수집 공백 10:00:18 ~ 11:24:27(84.2분)</li>', '<td>+169.0%</td>', '조회 실패(Splunk search HTTP 500) — 이 표는 만들지 못했습니다.',
                      '<li>잡음 제외 전 총 5,773건 중 3,086건 제외</li>', '<td>방화벽(pfSense)</td>']) {
    assert.ok(page.includes(part), part);
  }
  assert.ok(page.includes('&lt;b&gt;제목&lt;/b&gt;') && !page.includes('<b>제목</b>'));
  assert.ok(!/LAB/.test(page));
});

// 2026-12-03: the report's number is its target day's (DR-YYYYMMDD) and when a copy was made is a line of the head.
// Both come from the server as they are; the window shows them and makes up neither.
test('the preview shows when it was made in its head, and the window names the report by the number the server gave', () => {
  const page = renderToStaticMarkup(createElement(Dialog.ReportPreview, {report}));
  assert.ok(page.includes('<dt>생성 시각</dt><dd>2026-11-10 14:00:00 (KST)</dd>'));
  assert.ok(!page.includes('DR-'), 'the number is under the preview, not in it');
  const code = readFileSync(new URL('../src/components/DailyReportDialog.jsx', import.meta.url), 'utf8');
  assert.match(code, /\{state\.data \? `보고서 \$\{state\.data\.id\}` : '미리보기가 나오면 내려받을 수 있습니다\.'\}/);
  assert.ok(!/DR-/.test(code) && !/DR-/.test(readFileSync(new URL('../src/lib/dailyReport.js', import.meta.url), 'utf8')), 'no number is made in the browser');
});

test('the window opens on yesterday with the download waiting for a preview', () => {
  const page = html(createElement(Dialog.default, {draft: {day: '2026-11-07', comment: ''}, onDraft: () => {}, onClose: () => {}}));
  assert.ok(page.includes('role="dialog"') && page.includes('aria-modal="true"') && page.includes('일일 관제 보고서'));
  assert.ok(page.includes('type="date"') && page.includes('value="2026-11-07"') && page.includes(`max="${reportDates().max}"`) && page.includes(`min="${reportDates().min}"`));
  assert.ok(page.includes('maxLength="2000"') && page.includes('2000자 남음'));
  assert.ok(/aria-label="일일 보고서 다운로드"[^>]*disabled=""|disabled=""[^>]*aria-label="일일 보고서 다운로드"/.test(page));
  assert.ok(!/LAB/.test(page));
});

// 12/3: the report opens from the sidebar on every screen (tests/dashLayout.test.mjs); the dashboard's filter row has no button.
test('the report item is in the sidebar on every screen, and no longer in the filter row', () => {
  const layout = path => renderToStaticMarkup(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname: path, search: '', onLogout: () => {}}));
  for (const path of ['/console', '/console/firewall', '/console/tickets', '/console/mdr']) {
    assert.equal(layout(path).split('일일 보고서</span></button>').length, 2, path);
    assert.ok(!layout(path).includes('일일 보고서</button>'), path);
  }
});
