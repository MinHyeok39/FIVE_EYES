// AI 웹 위험도(실시간 연동 2단계) 화면 규칙. 시험 기준 ~/fe-notes/ml2_시험기준_20261125.json D3·X3·X4·F5·E4·E5·E7.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {
  AI_VERDICT_REQUIRED, CANDIDATE_NOTE, IDS_COLUMN, aiTicketDefaults, idsColumnTip, canCreateAiTicket, cleanText, columnNote, columnTip, evidenceText,
  footnote, idsText, labelInfo, responseBlockedByAi, showAiColumn, sourceSummaryText, verdictNote, webKeys,
} from '../src/lib/ml.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const BACKEND_LABELS = [...read('../../backend/app/queries_ml.py').match(/^LABELS = \(([^)]*)\)/m)[1].matchAll(/'([a-z_]+)'/g)].map(x => x[1]);

test('every label the backend can send has a text and a tip', () => {
  assert.equal(BACKEND_LABELS.length, 13);
  for (const label of BACKEND_LABELS) {
    const info = labelInfo(label, null, {risk: 50});
    assert.notEqual(info.text, '—', label);
    assert.ok(info.tip, label);
  }
});

test('the two branches read as decided on 11/24 and only ① has the orange class', () => {
  const one = labelInfo('suspect_unpaired', null, {risk: 54});
  assert.equal(one.text, '미탐 의심(경보 없는 출발지)');
  assert.match(one.tip, /출발지 단위 추정, 요청 단위 대조 아님/);
  assert.equal(one.cls, 'ml-badge ml-unpaired');
  assert.equal(one.score, 54);
  const two = labelInfo('suspect_paired', null, {risk: 54, ids: {count: 3}});
  assert.equal(two.text, '경보 출발지의 AI 고위험');
  assert.match(two.tip, /경보 3건\. 이 요청을 IPS가 잡았는지는 알 수 없음\(요청 단위 대조 아님\)/);
  assert.equal(two.cls, 'ml-badge ml-paired');
  for (const label of BACKEND_LABELS.filter(l => l !== 'suspect_unpaired')) {
    assert.ok(!labelInfo(label, null, {risk: 54}).cls.includes('ml-unpaired'), label);
  }
});

test('scores: shown for score labels, hidden where the backend gives none', () => {
  assert.equal(labelInfo('low', null, {risk: 12}).score, 12);
  assert.equal(labelInfo('low', null, {risk: 12}).text, '');
  assert.equal(labelInfo('ref', null, {risk: 33}).text, '참고');
  assert.equal(labelInfo('model_mismatch', null, {risk: 60}).score, 60);
  for (const label of ['format_mismatch', 'parse_fail', 'pending_score', 'no_record', 'not_covered', 'out_of_range']) {
    assert.equal(labelInfo(label, null, {risk: 60}).score, null, label);
  }
});

test('numbers in the texts follow the config', () => {
  const meta = {threshold: 40, reference_min: 32, pair_seconds: 90, settle_seconds: 20};
  assert.match(labelInfo('suspect_unpaired', meta, {}).tip, /^40점 이상 · 같은 출발지 ±90초/);
  assert.equal(labelInfo('ref', meta, {}).tip, '32~39점');
  assert.match(labelInfo('suspect_pending', meta, {}).tip, /110초/);
  assert.match(columnTip(), /38점 이상 = 기준 초과, 30~37 = 참고/);
  assert.match(footnote()[1], /±60초/);
  assert.equal(sourceSummaryText(7), '이 출발지의 AI 38점 이상 요청 7건(요청 단위 대조 아님)');
});

test('X3 control and direction characters are removed', () => {
  assert.equal(cleanText('a‮b‎c\u0000d\u001fe\u007ff⁦g'), 'abcdefg');
});

test('X4 thirty characters, surrogate pairs kept whole', () => {
  assert.equal(cleanText('가'.repeat(30), 30), '가'.repeat(30));
  assert.equal(cleanText('가'.repeat(31), 30), '가'.repeat(30) + '…');
  assert.equal(cleanText('x'.repeat(200), 30), 'x'.repeat(30) + '…');
  assert.equal(cleanText('😀'.repeat(31), 30), '😀'.repeat(30) + '…');
});

test('evidence line: at most three, cut, or the none-shown notice', () => {
  assert.equal(evidenceText({band: 'suspect', evidence: ['a', 'b', 'c', 'd']}), 'a · b · c');
  assert.equal(evidenceText({band: 'suspect', evidence: ['x'.repeat(31)]}), 'x'.repeat(30) + '…');
  assert.equal(evidenceText({band: 'suspect', evidence: [], evidence_status: 'none_shown'}), '보여 줄 근거 없음(점수는 그대로)');
  assert.equal(evidenceText({band: 'ref', evidence: []}), '');
});

test('IDS line by state', () => {
  assert.equal(idsText({ids: {state: 'pending'}}), '같은 출발지 ±60초 Suricata 경보: 확인 중');
  assert.equal(idsText({ids: {state: 'unknown'}}), '같은 출발지 ±60초 Suricata 경보: 확인 불가');
  assert.equal(idsText({ids: {state: 'none', count: 0}}), '같은 출발지 ±60초 Suricata 경보: 0건');
  assert.match(idsText({ids: {state: 'found', count: 3, checked_at: 1795400000}}), /^같은 출발지 ±60초 Suricata 경보: 3건 \(.+ 확인\)$/);
  assert.equal(idsText({}), '');
});

test('E7 the column shows only with a web row that has a key, never in DEMO or when off', () => {
  const web = {index: 'fiveeyes_web', event_key: 'v1.fiveeyes_web.1.' + 'a'.repeat(64)};
  const ids = {index: 'fiveeyes_ids', event_key: 'v1.fiveeyes_ids.1.' + 'b'.repeat(64)};
  assert.equal(showAiColumn([web, ids], {enabled: true, mode: 'live'}), true);
  assert.equal(showAiColumn([ids], {enabled: true, mode: 'live'}), false);
  assert.equal(showAiColumn([{index: 'fiveeyes_web'}], {enabled: true, mode: 'live'}), false);
  assert.equal(showAiColumn([web], {enabled: false, mode: 'live'}), false);
  assert.equal(showAiColumn([web], {enabled: true, mode: 'demo'}), false);
  assert.equal(showAiColumn([web], null), false);
  assert.deepEqual(webKeys([web, ids, web]), [web.event_key]);
  const many = Array.from({length: 60}, (_, i) => ({index: 'fiveeyes_web', event_key: `k${i}`}));
  assert.equal(webKeys(many).length, 50);
});

test('column note: failure first, then model mismatches', () => {
  assert.equal(columnNote({error: new Error('x')}, {}), 'AI 조회 실패');
  assert.equal(columnNote({}, {a: {label: 'model_mismatch'}, b: {label: 'low'}, c: {label: 'model_mismatch'}}), '모델 불일치 2행');
  assert.equal(columnNote({}, {}), '');
});

test('F5 a ticket only from ① with the configured model', () => {
  assert.equal(canCreateAiTicket({label: 'suspect_unpaired', model_ok: true}), true);
  for (const label of ['suspect_paired', 'suspect_pending', 'suspect_unknown', 'ref', 'model_mismatch']) {
    assert.equal(canCreateAiTicket({label, model_ok: true}), false, label);
  }
  assert.equal(canCreateAiTicket({label: 'suspect_unpaired', model_ok: false}), false);
});

test('E6 ticket defaults: medium, score is not a severity', () => {
  const d = aiTicketDefaults({risk: 54, request: 'GET /search.php', evidence: ['SQL 구문'], band: 'suspect'});
  assert.equal(d.severity, 'medium');
  assert.equal(d.title, 'AI 미탐 의심 · GET /search.php');
  assert.match(d.summary, /^AI 위험도 54\(참고용, 심각도 아님\)\. 같은 출발지 ±60초 Suricata 경보 없음\(출발지 단위 추정\)\. 근거\(참고용\): SQL 구문$/);
  assert.equal(aiTicketDefaults({risk: 54, request: 'x'.repeat(80)}).title, 'AI 미탐 의심 · ' + 'x'.repeat(60) + '…');
});

test('E5 response request waits for a true-positive verdict on AI tickets only', () => {
  assert.equal(responseBlockedByAi({origin: 'ai_suspect', verdict: 'pending'}), true);
  assert.equal(responseBlockedByAi({origin: 'ai_suspect', verdict: 'false_positive'}), true);
  assert.equal(responseBlockedByAi({origin: 'ai_suspect', verdict: 'true_positive'}), false);
  assert.equal(responseBlockedByAi({origin: null, verdict: 'pending'}), false);
  assert.match(AI_VERDICT_REQUIRED, /정탐 판정 뒤/);
});

test('E4 verdict → candidate list notice', () => {
  assert.equal(verdictNote({origin: 'ai_suspect', verdict: 'true_positive'}), '룰 후보 목록에 올라갑니다(IPS 담당 전달용)');
  assert.equal(verdictNote({origin: 'ai_suspect', verdict: 'benign'}), '오탐 모음 · 재학습 후보 탭에 올라갑니다(자동 학습 안 함)');
  assert.equal(verdictNote({origin: 'ai_suspect', verdict: 'pending'}), '');
  assert.equal(verdictNote({origin: null, verdict: 'true_positive'}), '');
  assert.match(CANDIDATE_NOTE, /학습에 자동으로 쓰지 않습니다/);
});

test('11/26 8011 점검: ② 요약 줄은 세는 기간을 괄호에 적고, IDS 열 머리는 기호 없이 뜻은 툴팁에', () => {
  assert.equal(sourceSummaryText(1, null, 'ticket'), '이 출발지의 AI 38점 이상 요청 1건(IPS 근거 시각 ±60초, 요청 단위 대조 아님)');
  assert.equal(sourceSummaryText(70, null, 'range'), '이 출발지의 AI 38점 이상 요청 70건(선택 기간, 요청 단위 대조 아님)');
  assert.equal(sourceSummaryText(3, {pair_seconds: 90}, 'ticket'), '이 출발지의 AI 38점 이상 요청 3건(IPS 근거 시각 ±90초, 요청 단위 대조 아님)');
  assert.equal(IDS_COLUMN, 'IPS 경보');
  assert.doesNotMatch(IDS_COLUMN, /±/);
  assert.match(idsColumnTip(), /같은 출발지 ±60초 Suricata 경보 유무/);
  assert.match(idsColumnTip(), /요청 단위 대조가 아닙니다/);
});
