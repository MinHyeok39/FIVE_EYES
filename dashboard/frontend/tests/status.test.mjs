import assert from 'node:assert/strict';
import {test} from 'node:test';
import {CONSOLE_STATUS, INTRO_STATUS, SIEM_CONNECTED, SIEM_DISCONNECTED, connectionStatus, modeOf} from '../src/lib/status.js';

const failed = status => ({error: 'x', errorStatus: status});
const ok = {data: {}};

test('too many results is not a Splunk error', () => {
  assert.equal(connectionStatus([ok, failed(413)], 'live'), 'too_many');
  assert.equal(connectionStatus([failed(413)], undefined), 'too_many');
});

test('a real failure wins over too many results', () => {
  assert.equal(connectionStatus([failed(413), failed(502)], 'live'), 'error');
  assert.equal(connectionStatus([failed(504)], 'live'), 'error');
  assert.equal(connectionStatus([{error: 'network'}], 'live'), 'error');
});

test('other rejected input keeps the known mode or says input', () => {
  assert.equal(connectionStatus([failed(422)], 'live'), 'live');
  assert.equal(connectionStatus([failed(422)], undefined), 'input');
});

test('no failure shows the mode or connecting', () => {
  assert.equal(connectionStatus([ok], 'demo'), 'demo');
  assert.equal(connectionStatus([], undefined), 'connecting');
});

// P7-1 D: the connection reads as SIEM Connected / Disconnected on both screens, decided by the same rule as before.
test('the mode comes from any answered call', () => {
  assert.equal(modeOf([{data: null}, {data: {mode: 'LIVE'}}]), 'live');
  assert.equal(modeOf([{data: {mode: 'DEMO'}}]), 'demo');
  assert.equal(modeOf([{data: null}, {error: 'x'}]), undefined);
});

test('both screens say SIEM Connected and SIEM Disconnected, and nowhere LIVE', () => {
  for (const table of [CONSOLE_STATUS, INTRO_STATUS]) {
    assert.equal(table.live[0], SIEM_CONNECTED);
    assert.equal(table.error[0], SIEM_DISCONNECTED);
    assert.equal(table.error[1], 'failed');
    assert.ok(Object.values(table).every(([words]) => !/LIVE/.test(words)));
  }
  assert.equal(SIEM_CONNECTED, 'SIEM Connected');
  assert.equal(SIEM_DISCONNECTED, 'SIEM Disconnected');
});

test('every state the rule can return has words on both screens', () => {
  const cases = [[[failed(502)], 'live'], [[failed(413)], 'live'], [[failed(422)], undefined], [[ok], 'demo'], [[ok], 'live'], [[], undefined]];
  for (const [states, mode] of cases) {
    const state = connectionStatus(states, mode);
    assert.ok(CONSOLE_STATUS[state] && INTRO_STATUS[state], state);
  }
});

test('the other console words are unchanged', () => {
  assert.deepEqual(CONSOLE_STATUS.demo, ['DEMO · SAMPLE DATA', 'demo']);
  assert.deepEqual(CONSOLE_STATUS.too_many, ['결과 과다 · 기간 축소', 'demo']);
  assert.deepEqual(CONSOLE_STATUS.tickets, ['티켓 저장소', 'live']);
  assert.deepEqual(CONSOLE_STATUS.connecting, ['CONNECTING', '']);
});
