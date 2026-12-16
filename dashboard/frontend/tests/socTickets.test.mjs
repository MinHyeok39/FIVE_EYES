// P6-8 관제 종결: list/detail helpers and the 소요 시간 formatter.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {escalationsHref, listStatus, socCloseStageText, socDuration, ticketRules} from '../src/lib/tickets.js';

test('socDuration: 분·초 under an hour, no seconds at or above an hour, 일·시간 at or above a day', () => {
  assert.equal(socDuration(5 * 60 + 19), '5분 19초');       // 문서 예시
  assert.equal(socDuration(3600 + 58 * 60), '1시간 58분');   // 문서 예시 (초 생략)
  assert.equal(socDuration(2 * 86400 + 3 * 3600), '2일 3시간'); // 문서 예시
  assert.equal(socDuration(0), '0초');
  assert.equal(socDuration(45), '45초');
  assert.equal(socDuration(300), '5분');     // whole minute: 0초 dropped (same as backend duration_text)
  assert.equal(socDuration(3600), '1시간');   // whole hour
  assert.equal(socDuration(86400), '1일');    // whole day
  assert.equal(socDuration(null), '—');
  // Divergence from backend duration_text is only ≥1시간 with lower nonzero units: it keeps them, the column drops them.
  assert.equal(socDuration(3600 + 2 * 60 + 30), '1시간 2분');  // backend duration_text → "1시간 2분 30초"
});

test('listStatus: escalated (even after CERT 완료) reads escalated; closed-without-escalation reads closed', () => {
  assert.equal(listStatus({soc_close_kind: 'escalated', status: 'closed'}), 'escalated');
  assert.equal(listStatus({soc_close_kind: 'escalated', status: 'escalated'}), 'escalated');
  assert.equal(listStatus({soc_close_kind: 'closed', status: 'closed'}), 'closed');
  assert.equal(listStatus({soc_close_kind: null, status: 'investigating'}), 'investigating');
});

test('socCloseStageText: result · time(MM-DD) · 소요, empty while open', () => {
  assert.equal(socCloseStageText({soc_close_kind: 'escalated', soc_closed_at: '2026-11-06T13:13:59+09:00', soc_duration_sec: 319}),
    'CERT 이관 · 11-06 13:13:59 · 소요 5분 19초');
  assert.equal(socCloseStageText({soc_close_kind: 'closed', soc_closed_at: '2026-11-06T13:23:14+09:00', soc_duration_sec: 874}),
    '종결 · 11-06 13:23:14 · 소요 14분 34초');
  assert.equal(socCloseStageText({soc_close_kind: null}), '');
});

test('escalationsHref keeps the query and highlights one ticket (no record flag)', () => {
  assert.equal(escalationsHref('FE-1', ''), '/console/escalations?ticket=FE-1');
  assert.equal(escalationsHref('FE-1', '?range=24h'), '/console/escalations?range=24h&ticket=FE-1');
});

// Screen-source checks (same style as introTrends/consoleCharts): columns, menu, CERT 완료, and no "LAB".
const read = f => readFileSync(new URL(f, import.meta.url), 'utf8');

test('tickets list: 접수/종결/소요 columns, no 갱신 column, soc_kind tabs, 대응 요청 대기, no in-page 이관 현황 tab', () => {
  const s = read('../src/pages/TicketsPage.jsx');
  assert.ok(s.includes('<th>접수</th>') && s.includes('<th>종결</th>') && s.includes('<th>소요 시간</th>'));
  assert.ok(!s.includes('<th>갱신</th>'));
  assert.ok(s.includes('listStatus(t)') && s.includes('대응 요청 대기'));
  assert.ok(s.includes("soc_kind: 'escalated'") && s.includes("soc_kind: 'closed'"));
  assert.ok(s.includes('socKindCounts'));  // CERT 이관·종결 탭 숫자는 stats.soc_by_kind에서
  assert.ok(!s.includes("to={'/console/escalations' + search}"));  // moved to the menu
});

test('CERT 이관 is its own console menu item', () => {
  const s = read('../src/lib/menu.js');
  assert.ok(s.includes("ESCALATIONS_PATH = '/console/escalations'") && s.includes("'CERT 이관'"));
});

test('CERT 이관 현황 can complete CERT (escalated→close)', () => {
  const s = read('../src/pages/EscalationsPage.jsx');
  assert.ok(s.includes('CERT 완료') && s.includes('/close'));
});

test('no P6-8 ticket screen text says "LAB"', () => {
  for (const f of ['../src/pages/TicketsPage.jsx', '../src/pages/TicketDetailPage.jsx', '../src/pages/EscalationsPage.jsx', '../src/components/CertCard.jsx', '../src/pages/OverviewPage.jsx']) {
    assert.ok(!/\bLAB\b/.test(read(f)), f);
  }
});

// Screen-check follow-ups (P6-8): CERT 완료 wording and shared soc numbers.
test('ticketRules: a ticket closed after escalation reads "CERT 완료된 티켓"; closed without escalation stays "종결된 티켓"', () => {
  const certDone = ticketRules({status: 'closed', verdict: 'true_positive', soc_close_kind: 'escalated'}, []);
  assert.ok(certDone.requestBlock.includes('CERT 완료된 티켓') && certDone.escalateBlock.includes('CERT 완료된 티켓'));
  const plain = ticketRules({status: 'closed', verdict: 'benign', soc_close_kind: 'closed'}, []);
  assert.ok(plain.requestBlock.includes('종결된 티켓') && !plain.requestBlock.includes('CERT 완료'));
});

test('the Dashboard no longer shows ticket numbers; the sidebar still counts open tickets and waiting escalations', () => {
  // 12/3 배치 개편: 티켓 처리 현황 박스를 없앴다(앞에는 soc_by_kind와 socDuration으로 여덟 칸을 그렸다).
  const s = read('../src/pages/OverviewPage.jsx');
  for (const gone of ['soc_by_kind', 'socDuration', 'ticketStats', '<Panel title="티켓 처리 현황"']) assert.ok(!s.includes(gone), gone);
  const layout = read('../src/components/ConsoleLayout.jsx');
  assert.ok(layout.includes('openTickets={ticketStats.data?.open_total}') && layout.includes('escalationsWaiting={ticketStats.data?.escalations_waiting}'));
});

test('detail: header badge follows soc kind, and the close card titles read CERT 완료', () => {
  const s = read('../src/pages/TicketDetailPage.jsx');
  assert.ok(s.includes('listStatus(ticket)'));                 // header badge: CERT 이관 for escalated-then-closed
  assert.ok(s.includes("'CERT 완료' : '종결됨'"));              // reopen card title
  assert.ok(s.includes('title="CERT 완료"'));                  // escalated ticket's close card
});

test('escalations: the last group reads CERT 완료 (최근 N일 kept)', () => {
  const s = read('../src/pages/EscalationsPage.jsx');
  assert.ok(s.includes("stage === 'closed' ? 'CERT 완료'") && s.includes('최근 {d.recent_closed_days}일'));
});
