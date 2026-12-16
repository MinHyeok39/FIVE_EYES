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

// N3-5: MDR 표 글자 버튼 폭. 공용 규칙(이벤트 표 ↗ 아이콘 22px)은 그대로 두고 mdr.css에서만 푼다.
test('MDR 글자 버튼은 mdr.css에서만 폭을 풀고 공용 style.css의 22px 규칙은 그대로', async () => {
  const {readFileSync} = await import('node:fs');
  const mdr = readFileSync(new URL('../src/styles/mdr.css', import.meta.url), 'utf8');
  const common = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  const rule = selector => {
    const at = mdr.indexOf(selector + ' {');
    assert.ok(at >= 0, `${selector} 규칙이 mdr.css에 있어야 함`);
    return mdr.slice(at, mdr.indexOf('}', at));
  };
  const sha = rule('.event-table td button.sha-copy');
  assert.match(sha, /width: auto/);
  assert.match(sha, /white-space: nowrap/);
  const detail = rule('.event-table td button.link-btn');
  assert.match(detail, /width: auto/);
  assert.match(detail, /min-height: 26px/);
  assert.ok(common.includes('.event-table td button { width: 22px; min-height: 22px; }'), '공용 아이콘 버튼 규칙은 바꾸지 않음');
});

// N3-5: "기존 티켓에 추가" 목록 묶음
test('추가 목록은 MDR 진행 중 → 네트워크 진행 중 → 종결 순, 종결만 고를 수 없음', async () => {
  const {attachGroups, ATTACH_CLOSED_NOTE} = await import('../src/lib/mdrDetections.js');
  const rows = [  // 서버 순서(최근 갱신 순)
    {id: 'FE-5', status: 'closed', source: 'mdr'},
    {id: 'FE-4', status: 'investigating', source: 'network'},
    {id: 'FE-3', status: 'new', source: 'mdr'},
    {id: 'FE-2', status: 'escalated', source: 'mdr'},
    {id: 'FE-1', status: 'closed', source: 'network'},
    {id: 'FE-0', status: 'response_requested'},  // source 없음 → 네트워크
  ];
  const groups = attachGroups(rows);
  assert.deepEqual(groups.map(g => g.key), ['mdr', 'network', 'closed']);
  assert.deepEqual(groups.map(g => g.rows.map(t => t.id)), [['FE-3', 'FE-2'], ['FE-4', 'FE-0'], ['FE-5', 'FE-1']]);
  assert.deepEqual(groups.map(g => g.disabled), [false, false, true]);
  assert.equal(groups.flatMap(g => g.rows).length, rows.length);  // 빠지는 티켓 없음
  assert.match(ATTACH_CLOSED_NOTE, /재개/);
});

test('추가 목록: 빈 묶음은 빠지고, 목록이 없으면 빈 배열', async () => {
  const {attachGroups} = await import('../src/lib/mdrDetections.js');
  assert.deepEqual(attachGroups(undefined), []);
  assert.deepEqual(attachGroups([]), []);
  assert.deepEqual(attachGroups([{id: 'FE-1', status: 'closed', source: 'mdr'}]).map(g => g.key), ['closed']);
  assert.deepEqual(attachGroups([{id: 'FE-1', status: 'new', source: 'mdr'}]).map(g => g.key), ['mdr']);
});
