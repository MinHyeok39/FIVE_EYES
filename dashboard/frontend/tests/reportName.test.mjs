// 티켓 보고서 이름(2026-12-05 팀장 둘째 지시): '이관 보고서' → '침해사고 보고서'. 티켓 상세 버튼(읽어 주기 이름·메뉴 이름 포함),
// 권고 조치 안내, 내려받는 파일 이름(서버·화면)이 모두 새 이름이다. 'CERT 이관' 메뉴·상태명은 그대로다.
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {REPORT_TITLE, STATUSES, reportName} from '../src/lib/tickets.js';
import {MENU} from '../src/lib/menu.js';

let server, ReportMenu, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ReportMenu = (await server.ssrLoadModule('/src/components/ReportMenu.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const html = element => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}}, element));

test('the name is one value; the file name is that name without spaces', () => {
  assert.equal(REPORT_TITLE, '침해사고 보고서');
  assert.equal(reportName('FE-20261205-001', 'md'), 'FE-20261205-001-침해사고보고서.md');
  assert.equal(reportName('FE-20261205-001', 'pdf'), 'FE-20261205-001-침해사고보고서.pdf');
  const server = read('../../backend/app/ticket_report.py');
  assert.match(server, /^REPORT_TITLE = '침해사고 보고서'$/m, 'the server uses the same name');
  assert.match(server, /^REPORT_FILE_STEM = REPORT_TITLE\.replace\(' ', ''\)$/m);
  assert.ok(read('../../backend/app/ticket_routes.py').includes("name = quote(f'{ticket_id}-{ticket_report.REPORT_FILE_STEM}.{format}')"));
});

test('the ticket button, its spoken name and its menu name use the new name', () => {
  const page = html(createElement(ReportMenu, {ticketId: 'FE-1'}));
  assert.ok(page.includes('침해사고 보고서 ▾') && page.includes('aria-label="FE-1 침해사고 보고서"'));
  assert.ok(read('../src/components/ReportMenu.jsx').includes('menuName = `${REPORT_TITLE} 형식`'));
  assert.ok(html(createElement(ReportMenu, {ticketId: 'FE-1', label: '보고서', floating: true})).includes('보고서 ▾'), 'the CERT list keeps its short label');
  assert.ok(read('../src/pages/TicketDetailPage.jsx').includes('권고 조치 <span className="muted">{REPORT_TITLE}에 들어갑니다</span>'));
});

test('CERT 이관 stays as the menu, the status and the history name', () => {
  assert.ok(MENU.some(item => item.includes('CERT 이관')));
  assert.equal(STATUSES.escalated.label, 'CERT 이관');
  assert.ok(read('../../backend/app/ticket_labels.py').includes("escalate='CERT 이관'"));
});

test('no screen, server or README text calls it 이관 보고서 any more (one dated comment says what it was)', () => {
  const left = [];
  const walk = dir => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) { if (name !== '__pycache__') walk(path); continue; }
      if (!/\.(jsx?|py|ya?ml|html|css|md)$/.test(name)) continue;
      readFileSync(path, 'utf8').split('\n').forEach((line, i) => { if (/이관 ?보고서/.test(line)) left.push(`${path}:${i + 1}`); });
    }
  };
  for (const dir of ['../src', '../../backend/app', '../../backend/config']) walk(fileURLToPath(new URL(dir, import.meta.url)));
  assert.equal(left.length, 1, left.join(' '));
  assert.match(left[0], /backend\/app\/ticket_report\.py:8$/);
  assert.match(read('../../backend/app/ticket_report.py').split('\n')[7], /^# 문서 제목\(2026-12-05 팀장 지시\): '이관 보고서' → '침해사고 보고서'/);
  assert.ok(!/이관 ?보고서/.test(read('../../README.md')));
});
