import assert from 'node:assert/strict';
import {test} from 'node:test';
import {
  BLOCKED_FILTER, RANGE_KEYS, SEVERITY_FILTER, blockedLabel, isBlocked, isDetectionKey,
  reconcileText, reconcileTone, sevKey, sevLabel,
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

test('근거 재확인 표시: 일치 / 시각 차이 N초 / 없음', () => {
  assert.equal(reconcileText({verdict: 'match', diff_seconds: 2}), '일치');
  assert.equal(reconcileText({verdict: 'time_diff', diff_seconds: 62}), '시각 차이 62초');
  assert.equal(reconcileText({verdict: 'time_diff', diff_seconds: -62}), '시각 차이 62초');
  assert.equal(reconcileText({verdict: 'absent', reason: 'not_found'}), '없음');
  assert.equal(reconcileText({verdict: 'absent', reason: 'no_sha'}), '없음 (SHA256 미입력)');
  assert.equal(reconcileTone('match'), 'ok');
  assert.equal(reconcileTone('time_diff'), 'warn');
  assert.equal(reconcileTone('absent'), 'muted');
});

test('필터 상수', () => {
  assert.deepEqual(RANGE_KEYS, ['24h', '7d', '14d']);
  assert.ok(SEVERITY_FILTER.includes('informational'));
  assert.deepEqual(BLOCKED_FILTER.map(([k]) => k), ['all', 'true', 'false']);
});
