// 탐지 유형 목록(도넛 옆 범례)의 이름 잘림(2026-12-04, 팀장 지시): 박스 안 폭이 860px보다 좁으면 추이 차트를 위에, 도넛·목록을 아래에.
// 이름 폭은 번들 글꼴(Noto Sans KR 12px, Roboto Mono 13px)의 글자 폭으로 잰 값이다(~/fe-tmp/ai-events-20261204/legend/measure_text.py).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const css = read('../src/style.css');
const LONGEST = 139;      // 'RFI / Command Injection' 138.5px, 'Path Traversal / 민감 파일' 137.7px
const COUNT_5 = 47;       // '12,345' 46.8px

test('the type list stacks under the trend below 860px of the box; the attackers box keeps its 640px rule', () => {
  assert.match(css, /^@container split-panel \(width < 640px\) \{ \.split \{ grid-template-columns: minmax\(0, 1fr\); \} \}$/m);
  assert.match(css, /^@container split-panel \(width < 860px\) \{ \.split:has\(> \.type-donut\) \{ grid-template-columns: minmax\(0, 1fr\); \} \}$/m);
  const page = read('../src/pages/OverviewPage.jsx');
  assert.ok(page.includes('<Panel title="탐지 유형" subtitle="빈 구간은 0으로 표시 · 경보 기준" className="split-panel">'), 'markup unchanged');
  assert.ok(page.includes('<Panel title="공격자·출발지" className="split-panel"'), 'the attackers box has no type donut, so the new rule never reaches it');
});

test('side by side from 860px the longest type name fits; below it the list has the whole box', () => {
  // 지금의 크기: 도넛 130px, 도넛과 목록 사이 14px, 목록 줄은 4px 여백 둘·색 8px·간격 6px 셋·건수(auto)·비율 54px.
  assert.match(read('../src/pages/OverviewPage.jsx'), /^const DONUT = 130; /m);
  assert.match(css, /^\.type-donut \{ display: flex; align-items: center; gap: 14px; \}$/m);
  assert.match(css, /^\.type-list > a, \.type-list > div \{ display: grid; grid-template-columns: 8px minmax\(0, 1fr\) auto 54px; align-items: center; gap: 6px; min-height: 24px; padding: 0 4px;/m);
  const nameCell = list => list - 8 - 8 - 18 - 54 - COUNT_5;
  const sideBySide = inner => nameCell((inner - 20) / 2 - 130 - 14);
  const stacked = inner => nameCell(inner - 130 - 14);
  assert.ok(sideBySide(860) >= LONGEST, String(sideBySide(860)));
  assert.ok(sideBySide(683) < LONGEST, 'the 1920px window with the sidebar folded: side by side cut the names (the reported case)');
  for (const inner of [420, 612, 683, 859]) assert.ok(stacked(inner) >= LONGEST, String(inner));
});

test('the longest type names are the ones measured; a longer new name has to be measured again', () => {
  const rules = read('../../backend/config/rules.yaml');
  const names = [...rules.slice(rules.indexOf('threat_types:'), rules.indexOf('threat_groups:')).matchAll(/name: ([^,]+),/g)].map(m => m[1]);
  assert.ok(names.length >= 10);
  const longest = Math.max(...names.map(n => n.length));
  assert.deepEqual(names.filter(n => n.length === longest), ['RFI / Command Injection']);
  assert.ok(names.every(n => n.length <= 'RFI / Command Injection'.length));
  assert.ok(names.includes('Path Traversal / 민감 파일'));
});
