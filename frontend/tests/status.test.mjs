import assert from 'node:assert/strict';
import {test} from 'node:test';
import {connectionStatus} from '../src/lib/status.js';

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
