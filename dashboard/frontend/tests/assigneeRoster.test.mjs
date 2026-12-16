// D5 (2026-11-19): analysis starts with an assignee from the roster; the screen says why before the click.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {ROSTER_BROKEN, ROSTER_MISSING, assigneeAllowed, assigneeOptions, reopenNeedsAssignee, rosterOf, startBlock} from '../src/lib/assignees.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const ROSTER = rosterOf({configured: true, assignees: ['가상분석가', '가상담당'], error: null});
const NONE = rosterOf({configured: false, assignees: [], error: null});
const BROKEN = rosterOf({configured: true, assignees: [], error: 'assignees.yaml: 이름이 1개 이상 있어야 합니다'});
const fresh = (assignee = '') => ({status: 'new', assignee});

test('rosterOf: nothing while loading, then the server answer as the screen uses it', () => {
  assert.equal(rosterOf(null), null);
  assert.deepEqual(ROSTER, {configured: true, names: ['가상분석가', '가상담당'], error: ''});
  assert.deepEqual(rosterOf({configured: false}), {configured: false, names: [], error: ''});
});

test('choices: the roster, and a stored name off the roster shown as it is (marked), never twice', () => {
  assert.deepEqual(assigneeOptions(ROSTER, '').map(o => o.value), ['', '가상분석가', '가상담당']);
  const outside = assigneeOptions(ROSTER, '예전담당');
  assert.deepEqual(outside.map(o => o.value), ['', '예전담당', '가상분석가', '가상담당']);
  assert.equal(outside[1].label, '예전담당 (명단 밖 · 기존 값)');
  assert.equal(outside[1].outside, true);
  assert.deepEqual(assigneeOptions(ROSTER, '가상담당').map(o => o.value), ['', '가상분석가', '가상담당']);
});

test('[분석 시작]: empty and off-roster are refused with what to do; a roster name passes', () => {
  assert.match(startBlock(fresh(), ROSTER), /명단에서 고르고 저장/);
  assert.match(startBlock(fresh('  '), ROSTER), /명단에서 고르고 저장/);
  assert.equal(startBlock(fresh('명단밖사람'), ROSTER), "담당 '명단밖사람'은(는) 명단에 없습니다 — 명단에서 다시 고르고 저장하세요");
  assert.equal(startBlock(fresh('가상담당'), ROSTER), '');
  assert.match(startBlock(fresh(), ROSTER, true), /\[저장\]을 먼저/);          // picked but not saved: the server sees the saved value
  assert.equal(startBlock(fresh('가상담당'), ROSTER, true), '');             // saved value already passes
});

test('[분석 시작]: no roster yet means only an empty assignee is refused; a broken roster stops it; other stages untouched', () => {
  assert.match(startBlock(fresh(), NONE), /입력하고 저장/);
  assert.equal(startBlock(fresh('누구든'), NONE), '');
  assert.equal(startBlock(fresh('가상담당'), BROKEN), ROSTER_BROKEN);
  assert.equal(startBlock(fresh(), null), '');                               // still loading: the server decides
  assert.equal(startBlock({status: 'investigating', assignee: ''}, ROSTER), '');
  assert.equal(assigneeAllowed(ROSTER, '가상분석가'), true);
  assert.equal(assigneeAllowed(ROSTER, '명단밖사람'), false);
  assert.equal(assigneeAllowed(BROKEN, '가상분석가'), false);
});

test('재개: only a closed ticket without an assignee picks one in the reopen form', () => {
  assert.equal(reopenNeedsAssignee({status: 'closed', assignee: ''}), true);
  assert.equal(reopenNeedsAssignee({status: 'closed', assignee: null}), true);
  assert.equal(reopenNeedsAssignee({status: 'closed', assignee: '예전담당'}), false);   // kept, even off the roster
  assert.equal(reopenNeedsAssignee({status: 'investigating', assignee: ''}), false);
});

test('screens: detail start button, basic panel, reopen form and both create forms use the roster', () => {
  const page = read('../src/pages/TicketDetailPage.jsx');
  assert.ok(page.includes('ticketRules(ticket, requests, unsaved)'));        // the stage-lock rules stay as they were
  assert.ok(page.includes("startBlock(ticket, roster, Boolean(dirty['기본 정보']))") && page.includes('disabled={Boolean(start)}'));
  assert.ok(page.includes("send('/reopen', needAssignee ? {assignee} : {})") && page.includes('reopenNeedsAssignee(ticket)'));
  assert.equal((page.match(/<AssigneeField /g) || []).length, 2);
  for (const file of ['../src/components/TicketForm.jsx', '../src/components/MdrForm.jsx']) {
    const s = read(file);
    assert.ok(s.includes('<AssigneeField roster={roster}') && s.includes('rosterOf(useApi(ROSTER_PATH, auth).data)'), file);
  }
  assert.ok(!read('../src/style.css').includes('assignee-note'));
});

let server, AssigneeField;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  AssigneeField = (await server.ssrLoadModule('/src/components/AssigneeField.jsx')).default;
});
after(() => server.close());

const field = props => renderToStaticMarkup(createElement(AssigneeField, {value: '', onChange: () => {}, ...props}));

test('assignee field: a select from the roster; a text box with a note when there is none or it is broken', () => {
  const select = field({roster: ROSTER, value: '예전담당'});
  assert.match(select, /<select/);
  assert.ok(select.includes('>가상분석가</option>') && select.includes('>예전담당 (명단 밖 · 기존 값)</option>'));
  assert.doesNotMatch(select, /<input/);
  const none = field({roster: NONE});
  assert.match(none, /<input/);
  assert.ok(none.includes(ROSTER_MISSING));
  assert.ok(field({roster: BROKEN}).includes(ROSTER_BROKEN));
  const loading = field({roster: null});
  assert.match(loading, /<input/);
  assert.ok(!loading.includes(ROSTER_MISSING));
  assert.match(field({roster: ROSTER, required: true}), /<option value="" disabled=""[^>]*>선택 안 함<\/option>/);
});
