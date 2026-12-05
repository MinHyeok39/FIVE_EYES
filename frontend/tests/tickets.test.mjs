import assert from 'node:assert/strict';
import {test} from 'node:test';
import {fileNameFrom} from '../src/api.js';
import {ESCALATION_STAGES, certBadge, certCardMode, certGuide, certProgress, durationText, elapsedText, eventDefaults, kstText, newResponseDraft, nextMenuIndex, reachedStages, recordHref, reportName, reportUrl, requestSummary, responseBlock, responseBody, stageNote, ticketRules} from '../src/lib/tickets.js';

// 단계 잠금(2026-11-18): 이관·종결이 요구하는 저장 항목(공격 결과·권고 조치·이번 주기 메모)을 갖춘 티켓으로 준비한다.
const ticket = (status, verdict = 'pending') => ({status, verdict, attack_success: 'attempted', recommendation: '출발지 차단', memos_this_cycle: 1});

test('no closed ticket is no record, never zero', () => {
  assert.equal(durationText(null), '기록 없음');
  assert.equal(durationText(undefined), '기록 없음');
  assert.equal(durationText(0), '0초');
  assert.equal(durationText(120), '2분');
  assert.equal(durationText(5400), '1.5시간');
  assert.equal(durationText(172800), '2.0일');
});

test('KST text keeps the stored clock time', () => {
  assert.equal(kstText('2026-11-06T12:34:56+09:00'), '2026-11-06 12:34:56');
  assert.equal(kstText(null), '—');
});

test('defaults come from the event and fall back to medium', () => {
  assert.deepEqual(eventDefaults({signature: 'SQLi', severity: 'High', n_src: '10.10.10.100', src_label: 'Kali'}), {title: 'SQLi', severity: 'high', src: '10.10.10.100', label: 'Kali'});
  assert.equal(eventDefaults({summary: '방화벽 block'}).severity, 'medium');
  assert.equal(eventDefaults({summary: 'x', severity: '-'}).severity, 'medium');
  assert.equal(eventDefaults({signature: 'x'.repeat(300)}).title.length, 200);
  const reply = eventDefaults({signature: 'r', n_src: '192.168.20.10', actor: {ip: '10.10.10.100', label: 'Kali'}});
  assert.equal(reply.src, '10.10.10.100');
  assert.equal(reply.label, 'Kali');
});

test('a skipped stage stays skipped', () => {
  const reached = reachedStages(ticket('closed'), [{to_value: 'new'}, {to_value: 'investigating'}, {to_value: 'closed'}, {to_value: 'v1.fiveeyes_ids.1.a'}]);
  assert.deepEqual([...reached].sort(), ['closed', 'investigating', 'new']);
});

test('rules match the backend transitions', () => {
  assert.equal(ticketRules(ticket('new'), []).canStart, true);
  assert.match(ticketRules(ticket('new', 'true_positive'), []).escalateBlock, /분석/);
  assert.match(ticketRules(ticket('new'), []).closeBlock, /분석/);
  assert.match(ticketRules(ticket('new'), []).requestBlock, /분석/);
  assert.match(ticketRules(ticket('investigating'), []).escalateBlock, /정탐/);
  assert.equal(ticketRules(ticket('investigating', 'true_positive'), []).escalateBlock, '');
  assert.equal(ticketRules(ticket('response_requested', 'true_positive'), []).escalateBlock, '');
  assert.match(ticketRules(ticket('escalated', 'true_positive'), []).escalateBlock, /이미/);
  assert.match(ticketRules(ticket('investigating'), []).closeBlock, /판정/);
  assert.equal(ticketRules(ticket('investigating', 'benign'), []).closeBlock, '');
  assert.equal(ticketRules(ticket('escalated', 'true_positive'), []).verdictLocked, true);
  const closed = ticketRules(ticket('closed', 'benign'), []);
  assert.equal(closed.editable, false);
  assert.equal(closed.canReopen, true);
});

test('an unhandled block request stops closing', () => {
  const open = [{status: 'requested'}, {status: 'done'}];
  assert.match(ticketRules(ticket('response_requested', 'true_positive'), open).closeBlock, /1건/);
  assert.equal(ticketRules(ticket('response_requested', 'true_positive'), [{status: 'rejected'}]).closeBlock, '');
});

test('menu keys wrap around', () => {
  assert.equal(nextMenuIndex(0, 1, 2), 1);
  assert.equal(nextMenuIndex(1, 1, 2), 0);
  assert.equal(nextMenuIndex(0, -1, 2), 1);
});

test('report names and urls', () => {
  assert.equal(reportName('FE-20261106-001', 'pdf'), 'FE-20261106-001-침해사고보고서.pdf');  // 12/5 보고서 이름
  assert.equal(reportUrl('FE-20261106-001', 'md'), '/api/tickets/FE-20261106-001/report?format=md');
});

test('the Korean file name wins over the plain fallback', () => {
  const header = `attachment; filename="FE-1-report.pdf"; filename*=UTF-8''${encodeURIComponent('FE-1-침해사고보고서.pdf')}`;
  assert.equal(fileNameFrom(header, 'x'), 'FE-1-침해사고보고서.pdf');
  assert.equal(fileNameFrom('attachment; filename="a.md"', 'x'), 'a.md');
  assert.equal(fileNameFrom(null, 'x'), 'x');
});

test('elapsed time reads in minutes and hours', () => {
  assert.equal(elapsedText(null), '—');
  assert.equal(elapsedText(59), '0분');
  assert.equal(elapsedText(1800), '30분');
  assert.equal(elapsedText(5400), '1시간 30분');
  assert.equal(elapsedText(90000), '1일 1시간');
});

test('a finished request reads as one line', () => {
  const done = {target: '10.10.10.100', status: 'rejected', handled_at: '2026-11-06T14:52:10+09:00', note: '내부 판단'};
  assert.equal(requestSummary(done), '10.10.10.100 · 거절 · 14:52 · 내부 판단');
  assert.equal(requestSummary({...done, status: 'done', note: null}), '10.10.10.100 · 완료 · 14:52');
  assert.equal(requestSummary({...done, note: 'ㄱ'.repeat(41)}), `10.10.10.100 · 거절 · 14:52 · ${'ㄱ'.repeat(40)}…`);
});

test('the card follows the escalation, and a reopened ticket can escalate again', () => {
  assert.equal(certCardMode(ticket('investigating')), 'before');
  assert.equal(certCardMode({status: 'investigating', escalated_at: '2026-11-06T14:43:50+09:00'}), 'before');
  assert.equal(certCardMode(ticket('escalated')), 'after');
  assert.equal(certCardMode({status: 'closed', escalated_at: '2026-11-06T14:43:50+09:00'}), 'after');
  assert.equal(certCardMode(ticket('closed')), 'closed_without_escalation');
});

test('the guide before escalating follows the verdict', () => {
  assert.equal(certGuide(ticket('investigating')), '정탐 판정 후 이관할 수 있습니다');
  assert.equal(certGuide(ticket('investigating', 'true_positive')), '이관 사유를 적고 CERT로 넘깁니다');
  assert.equal(certGuide(ticket('new', 'true_positive')), '먼저 분석을 시작하세요');
});

test('four badges, and the warning color past the limit', () => {
  const state = (stage, overdue = false) => ({stage, elapsed_seconds: 720, overdue});
  assert.equal(certBadge(state('ack_wait')).text, '접수 대기 · 12분');
  assert.equal(certBadge(state('acked')).text, '접수 확인됨');
  assert.equal(certBadge(state('replied')).text, '회신 수신');
  assert.equal(certBadge(state('closed')).text, '종결');
  assert.equal(certBadge(state('ack_wait')).color, ESCALATION_STAGES.ack_wait.color);
  assert.equal(certBadge(state('ack_wait', true)).color, 'var(--danger)');
  assert.equal(certBadge(state('acked', true)).color, 'var(--danger)');
});

test('the stage shows a note only past the limit', () => {
  assert.equal(stageNote({overdue: true, wait_minutes: 30}), '기준 30분 초과');
  assert.equal(stageNote({overdue: false, wait_minutes: 30}), '');
  assert.equal(stageNote(null), '');
});

test('the progress line shows finished steps with time and person', () => {
  const at = '2026-11-06T14:43:50+09:00';
  const [escalated, acked, replied] = certProgress({escalated_at: at, cert_ack_at: null, cert_ack_by: null, cert_reply_at: null});
  assert.deepEqual([escalated.done, escalated.label, escalated.time, escalated.title], [true, '이관', '14:43', '2026-11-06 14:43:50']);
  assert.deepEqual([acked.done, acked.label, acked.time], [false, '접수 확인', '']);
  assert.deepEqual([replied.done, replied.label, replied.time], [false, '회신', '']);
  const later = certProgress({escalated_at: at, cert_ack_at: '2026-11-06T14:50:00+09:00', cert_ack_by: '홍길동', cert_reply_at: '2026-11-07T09:05:00+09:00'});
  assert.deepEqual([later[1].time, later[1].by], ['14:50', '홍길동']);
  assert.deepEqual([later[2].label, later[2].time], ['회신 기록 시각', '11-07 09:05']);
});

test('the link to record a response keeps the filters', () => {
  assert.equal(recordHref('FE-1'), '/console/escalations?ticket=FE-1&record=1');
  assert.equal(recordHref('FE-1', '?range=24h'), '/console/escalations?range=24h&ticket=FE-1&record=1');
});

test('a new response starts at the step still missing', () => {
  const now = new Date('2026-11-06T06:00:30Z');
  const fresh = newResponseDraft({id: 'FE-1', cert_ack_at: null, cert_ack_by: null}, now);
  assert.deepEqual([fresh.kind, fresh.by, fresh.when, fresh.whenEdited], ['ack', '', '2026-11-06T15:00', false]);
  const acked = newResponseDraft({id: 'FE-1', cert_ack_at: 'x', cert_ack_by: '홍길동'}, now);
  assert.deepEqual([acked.kind, acked.by], ['reply', '홍길동']);
});

test('an empty reply and an ack without a person are stopped', () => {
  const draft = {kind: 'reply', by: '', when: '', whenEdited: false, text: '   '};
  assert.match(responseBlock(draft), /회신 내용/);
  assert.equal(responseBlock({...draft, text: '조치 완료'}), '');
  assert.match(responseBlock({...draft, kind: 'ack', text: ''}), /담당자/);
  assert.equal(responseBlock({...draft, kind: 'ack', by: '홍길동', text: ''}), '');
});

test('the body sends what each API takes, and an untouched time is left to the server', () => {
  const draft = {kind: 'ack', by: ' 홍길동 ', when: '2026-11-06T15:00', whenEdited: false, text: ' 접수함 '};
  assert.deepEqual(responseBody(draft), {received_by: '홍길동', received_at: null, note: '접수함'});
  assert.equal(responseBody({...draft, whenEdited: true}).received_at, '2026-11-06T15:00');
  assert.equal(responseBody({...draft, when: '', whenEdited: true}).received_at, null);
  assert.deepEqual(responseBody({...draft, kind: 'reply'}), {text: '접수함'});
});
