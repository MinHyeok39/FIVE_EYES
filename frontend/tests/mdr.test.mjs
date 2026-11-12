import assert from 'node:assert/strict';
import {test} from 'node:test';
import {
  MDR_SEVERITIES, SOURCES, blockTargetPlaceholder, evidenceEmptyNotice, mdrAlertErrors, mdrAlertPayload,
  mdrTicketSeverity, mdrTitleDefault, shortSha, sourceOrigin,
} from '../src/lib/mdr.js';

// Far enough ahead that any 2026 wall-clock time is in the past whatever the test machine's timezone.
const NOW = new Date('2027-01-01T00:00:00Z');
const good = (over = {}) => ({
  detected_at: '2026-11-12T15:39:36', host_name: 'TEST-PC01', vendor_severity: 'low',
  detection_name: 'Defense Evasion via crowdstrike_sample_detection',
  file_sha256: 'A'.repeat(64), console_url: 'https://falcon.us-2.crowdstrike.com/detections/1', note: '시험', ...over,
});

test('a well-formed alert has no errors', () => {
  assert.deepEqual(mdrAlertErrors(good(), NOW), {});
});

test('optional fields may be empty', () => {
  assert.deepEqual(mdrAlertErrors(good({file_sha256: '', console_url: '', note: ''}), NOW), {});
});

test('each bad field is flagged, mirroring the backend', () => {
  assert.ok(mdrAlertErrors(good({host_name: 'bad host'}), NOW).host_name);
  assert.ok(mdrAlertErrors(good({host_name: ''}), NOW).host_name);
  assert.ok(mdrAlertErrors(good({host_name: 'x'.repeat(64)}), NOW).host_name);
  assert.ok(mdrAlertErrors(good({vendor_severity: 'sev5'}), NOW).vendor_severity);
  assert.ok(mdrAlertErrors(good({detection_name: ''}), NOW).detection_name);
  assert.ok(mdrAlertErrors(good({detection_name: 'x'.repeat(201)}), NOW).detection_name);
  assert.ok(mdrAlertErrors(good({detected_at: ''}), NOW).detected_at);
  assert.ok(mdrAlertErrors(good({detected_at: 'nope'}), NOW).detected_at);
  assert.ok(mdrAlertErrors(good({detected_at: '2030-01-01T00:00:00'}), NOW).detected_at);
  assert.ok(mdrAlertErrors(good({file_sha256: 'zz'}), NOW).file_sha256);
  assert.ok(mdrAlertErrors(good({file_sha256: 'a'.repeat(63)}), NOW).file_sha256);
  assert.ok(mdrAlertErrors(good({console_url: 'https://evil.test/x'}), NOW).console_url);
  assert.ok(mdrAlertErrors(good({console_url: 'http://falcon.us-2.crowdstrike.com/x'}), NOW).console_url);
  assert.ok(mdrAlertErrors(good({note: 'x'.repeat(1001)}), NOW).note);
});

test('ticket severity defaults from the vendor, informational is low, unknown is medium', () => {
  assert.equal(mdrTicketSeverity('high'), 'high');
  assert.equal(mdrTicketSeverity('informational'), 'low');
  assert.equal(mdrTicketSeverity('what'), 'medium');
});

test('title default is "<단말> · <탐지명>" and is clamped to 200', () => {
  assert.equal(mdrTitleDefault('TEST-PC01', '시험 탐지'), 'TEST-PC01 · 시험 탐지');
  assert.equal(mdrTitleDefault('', '탐지명'), '탐지명');
  assert.equal(mdrTitleDefault('호스트', ''), '호스트');
  assert.equal(mdrTitleDefault('a'.repeat(120), 'b'.repeat(120)).length, 200);
});

test('payload trims, lower-cases the hash, and nulls empty optionals', () => {
  const p = mdrAlertPayload(good({file_sha256: 'A'.repeat(64), console_url: '  ', note: ''}));
  assert.equal(p.file_sha256, 'a'.repeat(64));
  assert.equal(p.console_url, null);
  assert.equal(p.note, null);
  assert.equal(p.host_name, 'TEST-PC01');
});

test('short sha is the first 12 characters', () => {
  assert.equal(shortSha('abcdef0123456789'), 'abcdef012345');
  assert.equal(shortSha(''), '');
});

test('the list origin cell names the endpoint for MDR and the attacker IP for network', () => {
  assert.deepEqual(sourceOrigin({source: 'mdr', primary_dst: 'TEST-PC01', primary_src: null}), {mono: false, text: '단말 TEST-PC01'});
  assert.deepEqual(sourceOrigin({source: 'network', primary_src: '10.10.10.100'}), {mono: true, text: '10.10.10.100'});
  assert.equal(sourceOrigin({source: 'network', primary_src: null}).text, '—');
});

test('an empty-evidence MDR ticket reads as a notice, not an error', () => {
  assert.match(evidenceEmptyNotice({source: 'mdr'}), /단말 탐지\(MDR\)/);
  assert.doesNotMatch(evidenceEmptyNotice({source: 'network'}), /MDR/);
});

test('an MDR block request does not suggest the example attacker IP', () => {
  assert.equal(blockTargetPlaceholder({source: 'mdr'}), '차단할 공격자 IP');
  assert.equal(blockTargetPlaceholder({source: 'network', primary_src: '1.2.3.4'}), '1.2.3.4');
  assert.equal(blockTargetPlaceholder({source: 'network', primary_src: null}), '10.10.10.100');
});

test('source and vendor-severity maps have the expected keys', () => {
  assert.deepEqual(Object.keys(SOURCES).sort(), ['mdr', 'network']);
  assert.equal(SOURCES.mdr.label, 'MDR');
  assert.deepEqual(Object.keys(MDR_SEVERITIES).sort(), ['critical', 'high', 'informational', 'low', 'medium']);
});
