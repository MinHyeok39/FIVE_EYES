// Dashboard 수치 네 칸 아래 작은 글씨(2026-12-04 시안 확정): 탐지 'Drop n · 경보만 n', 차단 'IPS n + 방화벽 n',
// 단말 탐지(MDR) '전체 n 중 Medium 이상', AI 칸(12/5 이름 AI 위험 판정) '미탐 의심 n · 출발지 n'. 큰 숫자·이름·링크·색은 그대로.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {AI_TIP, DETECT_TIP, MDR_TIP, aiCell, blockCell, detectCell, kpiCells, mdrCell} from '../src/lib/kpiCells.js';

const ok = data => ({data, error: '', loading: false});
const kpi = (drop, alert, fw, wdrop = 0) => ({cards: {ids_detections: {value: drop + alert + wdrop}, fw_block: {value: fw + 5, attack_sources: fw}},
  suricata_actions: [{action: 'Drop', count: drop}, {action: 'wDrop', count: wdrop}, {action: 'alert', count: alert}]});
const AI = {mode: 'live', value: 148, sources: 3, threshold: 38, pair_seconds: 60, unpaired: 12, unpaired_pending: 0, unpaired_unknown: 0};
const MDR = {mode: 'live', value: 21, total: 73, hosts: 1, levels: {critical: 0, high: 13, medium: 8}, tone: 'danger'};
const text = cell => cell.sub.map(p => p.text).join('');

// 12/5 지시로 탐지 칸이 바뀌었다(IPS 경보 + 방화벽, 'IPS n + 방화벽 n', 경보만은 툴팁). 자세한 시험은 detectSum.test.mjs.
test('탐지: IPS alerts plus firewall blocks; 경보만 moved to the tooltip, no colour', () => {
  const cell = detectCell(ok(kpi(334, 44, 112)), '', true);
  assert.equal(text(cell), 'IPS 378 + 방화벽 112');
  assert.deepEqual(cell.sub, [{text: 'IPS 378 + 방화벽 112'}]);
  assert.equal(cell.value, 378 + 112);
  assert.equal(text(detectCell(ok(kpi(1234, 5, 0)), '', true)), 'IPS 1,239 + 방화벽 0');
  assert.equal(DETECT_TIP(true), 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 제외)');
  assert.equal(cell.tip, 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 제외). 이 중 경보만(차단 안 됨) 44');
});

test('차단: IPS Drop plus firewall; the tooltip is unchanged', () => {
  const cell = blockCell(ok(kpi(334, 44, 112)), '', true);
  assert.equal(text(cell), 'IPS 334 + 방화벽 112');
  assert.equal(cell.value, 334 + 112);
  assert.equal(cell.tip, 'IPS Drop 판정 + 방화벽 차단(외부 출발지, 잡음 제외)');
});

test('단말 탐지(MDR): the whole count, then what the big number is; the colour and tooltip are unchanged', () => {
  const cell = mdrCell(ok(MDR), '');
  assert.equal(text(cell), '전체 73 중 Medium 이상');
  assert.equal(cell.value, 21);
  assert.equal(cell.tone, 'danger');
  assert.equal(cell.tip, `${MDR_TIP}\nCritical 0 · High 13 · Medium 8`);
});

test('AI 위험 판정: 미탐 의심 and 출발지, no colour; the tooltip says the event list\'s rule with the server\'s window', () => {
  const cell = aiCell(ok(AI), '');
  assert.equal(text(cell), '미탐 의심 12 · 출발지 3');
  assert.ok(cell.sub.every(p => !p.tone) && cell.tone === '');
  assert.deepEqual(cell.tip.split('\n'), ['AI 기반 위험도 판정 모델이 38점 이상으로 판정한 웹 요청(서버 도달 기준)', '선택 기간·공격자 필터 기준', '출발지: 그 요청을 보낸 출발지 IP 수',
    '미탐 의심: 같은 출발지에서 ±60초 안에 Suricata 경보가 없던 요청(이벤트 탐색 유형과 같은 기준)']);
  assert.equal(AI_TIP(40, 90).split('\n')[3], '미탐 의심: 같은 출발지에서 ±90초 안에 Suricata 경보가 없던 요청(이벤트 탐색 유형과 같은 기준)');
  const waiting = aiCell(ok({...AI, unpaired_pending: 2, unpaired_unknown: 1}), '');
  assert.deepEqual(waiting.tip.split('\n').slice(4), ['확인 중 2건(경보 색인을 기다리는 최근 요청)은 미탐 의심에 넣지 않음', '확인 불가 1건은 미탐 의심에 넣지 않음']);
  const failed = aiCell(ok({...AI, unpaired: null, unpaired_pending: null, unpaired_unknown: null, unpaired_note: 'Suricata 경보 대조에 실패해 미탐 의심을 세지 않았습니다'}), '');
  assert.equal(text(failed), '미탐 의심 — · 출발지 3');
  assert.equal(failed.tip.split('\n').at(-1), 'Suricata 경보 대조에 실패해 미탐 의심을 세지 않았습니다');
  assert.equal(failed.value, 148, 'the big number stays');
  assert.equal(text(aiCell(ok({mode: 'live', value: 0, sources: 0, threshold: 38, unpaired: 0}), '')), '미탐 의심 0 · 출발지 0');
});

test('the four cells keep their order and links; 차단 룰(미차단) is still written in no cell', () => {
  const cells = kpiCells({kpi: ok(kpi(334, 44, 112, 3)), ai: ok(AI), mdr: ok(MDR), excludeSystem: true, search: '?range=7d'});
  assert.deepEqual(cells.map(text), ['IPS 381 + 방화벽 112', 'IPS 334 + 방화벽 112', '전체 73 중 Medium 이상', '미탐 의심 12 · 출발지 3']);
  assert.deepEqual(cells.map(c => c.href), ['/console/detections?range=7d', '/console/firewall?range=7d', '/console/mdr?range=7d',
    '/console/events?range=7d&source=fiveeyes_web&ai=suspect']);
  assert.ok(cells.every(c => !c.tip.includes('차단 룰') && !text(c).includes('차단 룰')));
});
