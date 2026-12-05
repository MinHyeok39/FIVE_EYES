// Dashboard 탐지 칸 = IPS + 방화벽(2026-12-05 팀장 지시). 큰 숫자는 Suricata IPS 경보 수 + 방화벽 차단 수(차단 칸과 같은 값:
// 외부 출발지, 잡음 규칙·공격자 필터 적용), 작은 글씨 'IPS n + 방화벽 n', 툴팁 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 제외).
// 이 중 경보만(차단 안 됨) n'. 차단 칸·이동 화면은 그대로. 칸 글자 폭은 번들 글꼴로 잰 값(~/fe-tmp/report-detect-ai-20261205/kpi_width.py).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {DETECT_TIP, blockCell, detectCell, kpiCells} from '../src/lib/kpiCells.js';

const ok = data => ({data, error: '', loading: false});
const kpi = ({drop = 0, alert = 0, wdrop = 0, fw = 0, fwAll = fw + 9} = {}) => ({
  cards: {ids_detections: {value: drop + alert + wdrop}, fw_block: {value: fwAll, attack_sources: fw}},
  suricata_actions: [{action: 'Drop', count: drop}, {action: 'wDrop', count: wdrop}, {action: 'alert', count: alert}]});
const text = cell => cell.sub.map(p => p.text).join('');

test('탐지 = IPS alerts + the firewall number the 차단 cell uses (external sources, not every block)', () => {
  const data = kpi({drop: 334, alert: 44, fw: 112, fwAll: 500});
  const detect = detectCell(ok(data), '', true), block = blockCell(ok(data), '', true);
  assert.equal(detect.value, 378 + 112);
  assert.equal(text(detect), 'IPS 378 + 방화벽 112');
  assert.equal(text(block), 'IPS 334 + 방화벽 112', '차단 is unchanged');
  assert.equal(detect.value - block.value, 44, '탐지 − 차단 = 경보만 while there is no would-drop rule');
  assert.ok(detect.sub.every(part => !part.tone) && detect.tone === '', 'no orange any more: 경보만 is in the tooltip');
});

test('탐지 − 차단 is 경보만 plus the would-drop rule when there is one; the tooltip names 경보만 (alert) only', () => {
  const data = kpi({drop: 10, alert: 5, wdrop: 3, fw: 7});
  const [detect, block] = kpiCells({kpi: ok(data), ai: ok(null), mdr: ok(null), excludeSystem: true, search: ''});
  assert.equal(detect.value - block.value, 5 + 3);
  assert.equal(detect.tip, 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 제외). 이 중 경보만(차단 안 됨) 5');
  assert.ok(!detect.tip.includes('차단 룰'));
});

test('the tooltip follows the system-traffic switch like 차단, and has no number before the values come', () => {
  assert.equal(DETECT_TIP(true), 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 제외)');
  assert.equal(DETECT_TIP(false), 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 포함)');
  assert.equal(detectCell(ok(kpi({alert: 2})), '', false).tip, 'Suricata IPS 경보 + 방화벽 차단(외부 출발지, 잡음 포함). 이 중 경보만(차단 안 됨) 2');
  const waiting = detectCell({data: null, error: '', loading: true}, '', true);
  assert.deepEqual([waiting.value, waiting.sub, waiting.tip, waiting.usual], [null, null, DETECT_TIP(true), 'IPS 888 + 방화벽 88']);
  const failed = detectCell({data: null, error: 'x', loading: false}, '', true);
  assert.deepEqual([failed.value, failed.tip], [null, '값을 가져오지 못했습니다: x']);
});

test('no firewall number (older reply) counts as 0, and the cell still opens the detections screen', () => {
  const data = {cards: {ids_detections: {value: 12}}, suricata_actions: [{action: 'alert', count: 12}]};
  const cell = detectCell(ok(data), '?range=7d', true);
  assert.deepEqual([cell.value, text(cell), cell.href], [12, 'IPS 12 + 방화벽 0', '/console/detections?range=7d']);
  assert.equal(text(detectCell(ok(kpi({drop: 1000, alert: 234, fw: 1234})), '', true)), 'IPS 1,234 + 방화벽 1,234');
});

test('the cell line never wraps: one nowrap line, and the measured texts fit at 1415px and 1920px', () => {
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  // 칸 안 폭의 바탕이 된 규칙. 바뀌면 kpi_width.py로 다시 잰다.
  assert.match(css, /^\.kpis \{ display: grid; grid-template-columns: repeat\(4, minmax\(0, 1fr\)\); gap: 8px; \}$/m);
  assert.match(css, /^\.kpi \{ display: flex; flex-direction: column; gap: 2px; min-width: 0; padding: 12px; border: 1px solid/m);
  assert.match(css, /^\.kpi small \{ overflow: hidden; color: var\(--text-2\); font-size: var\(--fs-11\); text-overflow: ellipsis; white-space: nowrap; \}$/m);
  assert.match(css, /^\.dash-top \{ display: grid; grid-template-columns: minmax\(0, 1fr\) minmax\(0, 40%\); gap: 14px;/m);
  // 칸 안 폭(px): 창 − 스크롤 막대(0~17) − 왼쪽(접힘 80, 열림·고정 256) − 오른쪽 28. 1431 이하는 한 열, 넘으면 오른쪽 열 40%.
  const inner = {'1415 접힘': 290.5, '1415 열림': 246.5, '1920 접힘': 147.5, '1920 열림·고정': 129.9};
  // 13px(작은 글씨)·15px(이름) 폭.
  const measured = {'IPS 378 + 방화벽 112': 117.8, 'IPS 1,234 + 방화벽 112': 128.6, '단말 탐지(MDR)': 100.7};
  for (const [where, room] of Object.entries(inner)) for (const [line, w] of Object.entries(measured)) assert.ok(w <= room, `${line} in ${where}`);
});
