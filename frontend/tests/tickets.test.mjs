import assert from 'node:assert/strict';
import {test} from 'node:test';
import {durationText, eventDefaults, kstText, reachedStages, ticketRules, valueLabel} from '../src/lib/tickets.js';

const ticket = (status, verdict = 'pending') => ({status, verdict});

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
  assert.equal(ticketRules(ticket('escalated', 'true_positive'), []).canRecordReply, true);
  assert.equal(ticketRules(ticket('investigating', 'true_positive'), []).canRecordReply, false);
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

test('value labels read as words and unknown values stay visible', () => {
  assert.equal(valueLabel('true_positive'), '정탐');
  assert.equal(valueLabel('escalated'), 'CERT 이관');
  assert.equal(valueLabel('10.10.10.100'), '10.10.10.100');
});
