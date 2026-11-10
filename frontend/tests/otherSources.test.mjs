// Stage 6: what the other-sources list leaves out is counted under it, never dropped silently.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {leftOutNotes, replyBlockNote} from '../src/lib/format.js';

test('left out alerts are counted under the list', () => {
  assert.deepEqual(leftOutNotes({outside: 219, server_response: 852}), [
    '실습망 밖 통신 219건(공격 대상 무관) · 목록에서 제외',
    '응답 기반 탐지 852건 · 목록에서 제외(탐지 화면에 "응답 기반 · 상대 …"로 표시)',
  ]);
  assert.deepEqual(leftOutNotes({outside: 0, server_response: 1}), ['응답 기반 탐지 1건 · 목록에서 제외(탐지 화면에 "응답 기반 · 상대 …"로 표시)']);
  assert.deepEqual(leftOutNotes({outside: 0, server_response: 0}), []);
  assert.deepEqual(leftOutNotes(undefined), []);
});

// (나): blocked reply packets are counted under the list, and the firewall screen says they are part of the blocks.
test('blocked reply packets are a part of the blocks, shown only when there are some', () => {
  assert.deepEqual(leftOutNotes({outside: 0, server_response: 852, reply_block: 156}), [
    '응답 기반 탐지 852건 · 목록에서 제외(탐지 화면에 "응답 기반 · 상대 …"로 표시)',
    '응답 패킷 차단 156건 · 목록에서 제외(방화벽 화면에 "응답 패킷 차단 · 상대 …"로 표시)',
  ]);
  assert.deepEqual(leftOutNotes({outside: 0, server_response: 0, reply_block: 0}), []);
  assert.equal(replyBlockNote({blocks: 9827, reply: 156}), '차단 9,827건 — 이 중 응답 패킷 차단 156건(상태 없는 응답, 공격 요청 차단 아님)');
  assert.equal(replyBlockNote({blocks: 58, reply: 0}), '');
  assert.equal(replyBlockNote(undefined), '');
});
