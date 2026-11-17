import assert from 'node:assert/strict';
import {test} from 'node:test';
import {
  BLOCKED_FILTER, RANGE_KEYS, SEVERITY_FILTER, blockedLabel, detectionLabel, isBlocked, isDetectionKey,
  kstStamp, reconcileText, reconcileTone, sevKey, sevLabel,
} from '../src/lib/mdrDetections.js';

test('detection_key는 64자리 16진수만 통과', () => {
  assert.ok(isDetectionKey('a'.repeat(64)));
  assert.ok(isDetectionKey('ABCDEF' + '0'.repeat(58)));
  assert.ok(!isDetectionKey('a'.repeat(63)));
  assert.ok(!isDetectionKey('xyz'));
  assert.ok(!isDetectionKey(''));
});

test('blocked는 문자열·불리언·대소문자를 모두 처리', () => {
  assert.equal(isBlocked(true), true);
  assert.equal(isBlocked(false), false);
  assert.equal(isBlocked('true'), true);
  assert.equal(isBlocked('True'), true);   // 대문자
  assert.equal(isBlocked('false'), false);
  assert.equal(isBlocked('False'), false);
  assert.equal(isBlocked('0'), false);
  assert.equal(blockedLabel('True'), '차단');
  assert.equal(blockedLabel('false'), '탐지만');
});

test('severity_name은 대소문자 무관으로 라벨을 찾는다', () => {
  assert.equal(sevKey('Low'), 'low');
  assert.equal(sevLabel('Low'), 'Low');
  assert.equal(sevLabel('HIGH'), 'High');
  assert.equal(sevLabel('critical'), 'Critical');
  assert.equal(sevLabel('weird'), 'weird');  // 모르면 원문
  assert.equal(sevLabel(''), '—');
});

test('근거 재확인 표시: 0초=일치, 그 외 일치는 차이 표기, 범위 밖=시각 차이/없음', () => {
  assert.equal(reconcileText({verdict: 'match', diff_seconds: 0}), '일치');
  assert.equal(reconcileText({verdict: 'match', diff_seconds: 62}), '일치 · 62초 차이');
  assert.equal(reconcileText({verdict: 'match', diff_seconds: -62}), '일치 · 62초 차이');
  assert.equal(reconcileText({verdict: 'time_diff', diff_seconds: 300}), '시각 차이 300초');
  assert.equal(reconcileText({verdict: 'absent', reason: 'not_found'}), '없음');
  assert.equal(reconcileText({verdict: 'absent', reason: 'no_sha'}), '없음 (SHA256 미입력)');
  assert.equal(reconcileTone('match'), 'ok');
  assert.equal(reconcileTone('time_diff'), 'warn');
  assert.equal(reconcileTone('absent'), 'muted');
});

test('탐지명 기본은 <tactic> via <technique>, 없으면 API name', () => {
  assert.equal(detectionLabel({tactic: 'Malware', technique: 'Malicious File', detection_name: 'SampleTemplateDetection'}),
    'Malware via Malicious File');
  assert.equal(detectionLabel({tactic: '', technique: '', detection_name: 'SampleTemplateDetection'}), 'SampleTemplateDetection');
  assert.equal(detectionLabel({}), '—');
});

test('kstStamp은 티켓과 같은 YYYY-MM-DD HH:MM:SS(KST)', () => {
  // 06:52:28 UTC = 15:52:28 KST
  assert.equal(kstStamp(Date.parse('2026-11-12T06:52:28Z') / 1000), '2026-11-12 15:52:28');
  assert.equal(kstStamp(''), '—');
  assert.equal(kstStamp(null), '—');
});

test('필터 상수', () => {
  assert.deepEqual(RANGE_KEYS, ['24h', '7d', '14d']);
  assert.ok(SEVERITY_FILTER.includes('informational'));
  assert.deepEqual(BLOCKED_FILTER.map(([k]) => k), ['all', 'true', 'false']);
});
