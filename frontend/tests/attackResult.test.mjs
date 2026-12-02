import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {ATTACK_FIXED_NOTE, ATTACK_NOT_APPLICABLE, ATTACK_RESELECT_NOTE, ATTACK_RESULTS, NO_ATTACK_VERDICTS, VERDICTS, attackForVerdict, attackOptions} from '../src/lib/tickets.js';

// 판정과 공격 결과: 오탐·정상 행위는 '해당 없음' 고정, 그 밖의 판정은 '해당 없음'을 고를 수 없다(서버 409와 같은 규칙).
const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const FOUR = ['unknown', 'blocked', 'attempted', 'succeeded'];

test('not applicable is one more attack result with its own label', () => {
  assert.deepEqual(Object.keys(ATTACK_RESULTS), [...FOUR, 'not_applicable']);
  assert.equal(ATTACK_RESULTS.not_applicable.label, '해당 없음');
  assert.equal(ATTACK_NOT_APPLICABLE, 'not_applicable');
  assert.deepEqual(NO_ATTACK_VERDICTS, ['false_positive', 'benign']);
  NO_ATTACK_VERDICTS.forEach(v => assert.ok(VERDICTS[v], v));
});

test('false positive and benign fix the attack result to not applicable, whatever it was', () => {
  for (const verdict of NO_ATTACK_VERDICTS) {
    for (const attack of [...FOUR, 'not_applicable', '']) assert.equal(attackForVerdict(verdict, attack), 'not_applicable', `${verdict} ${attack}`);
    assert.deepEqual(attackOptions(verdict), [['not_applicable', '해당 없음']]);
  }
});

test('pending and true positive keep their four choices and never offer not applicable', () => {
  for (const verdict of ['pending', 'true_positive']) {
    assert.deepEqual(attackOptions(verdict).map(([k]) => k), FOUR);
    FOUR.forEach(attack => assert.equal(attackForVerdict(verdict, attack), attack));
  }
});

test('a verdict changed away from false positive or benign leaves the attack result to be chosen again', () => {
  assert.equal(attackForVerdict('true_positive', 'not_applicable'), '');
  assert.equal(attackForVerdict('pending', 'not_applicable'), '');
  assert.equal(attackForVerdict('true_positive', ''), '');                                   // 아직 안 골랐으면 그대로 안 고른 상태
  assert.equal(attackForVerdict('benign', attackForVerdict('true_positive', 'succeeded')), 'not_applicable');   // 정탐·성공 → 정상 행위
});

test('the verdict panel applies the rule: fixed select, choose-again note, no save until chosen', () => {
  const page = read('../src/pages/TicketDetailPage.jsx');
  assert.ok(page.includes('onChange={e => changeVerdict(e.target.value)}'), 'changing the verdict goes through the rule');
  assert.ok(page.includes('setAttack(attackForVerdict(next, attack))'));
  assert.ok(page.includes('disabled={!rules.editable || locked || saving || attackFixed}'), 'the attack select is fixed for false positive and benign');
  assert.ok(page.includes('attackOptions(verdict)'));
  assert.ok(page.includes('{reselect && <option value="" disabled>선택하세요</option>}'));
  assert.ok(page.includes('{ATTACK_FIXED_NOTE}') && page.includes('{ATTACK_RESELECT_NOTE}'));
  assert.ok(page.includes('disabled={saving || locked || same || reselect ||'), 'no save while the attack result is not chosen');
  assert.ok(page.includes("if (attack && attack !== ticket.attack_success) changes.attack_success = attack;"), 'an unchosen result is never sent');
  assert.match(ATTACK_FIXED_NOTE, /해당 없음/);
  assert.match(ATTACK_RESELECT_NOTE, /다시 고르세요/);
});
