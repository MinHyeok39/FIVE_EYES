// Stage 6: what the other-sources list leaves out is counted under it, never dropped silently.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {leftOutNotes} from '../src/lib/format.js';

test('left out alerts are counted under the list', () => {
  assert.deepEqual(leftOutNotes({outside: 219, server_response: 852}), [
    '실습망 밖 통신 219건(공격 대상 무관) · 목록에서 제외',
    '응답 기반 탐지 852건 · 목록에서 제외(탐지 화면에 "응답 기반 · 상대 …"로 표시)',
  ]);
  assert.deepEqual(leftOutNotes({outside: 0, server_response: 1}), ['응답 기반 탐지 1건 · 목록에서 제외(탐지 화면에 "응답 기반 · 상대 …"로 표시)']);
  assert.deepEqual(leftOutNotes({outside: 0, server_response: 0}), []);
  assert.deepEqual(leftOutNotes(undefined), []);
});
