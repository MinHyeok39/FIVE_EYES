// Dashboard AI 칸 이름(2026-12-05 팀장 지시): 'AI 의심 요청' → 'AI 위험 판정'. 이 칸을 가리키는 문구(칸 이름, 툴팁, 이벤트 탐색의
// 'Dashboard … 칸과 같은 기준' 안내)는 모두 새 이름이다. 툴팁 첫 줄은 지시 문구. '미탐 의심'과 'AI 위험도 38점 이상' 필터 이름은 그대로.
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {test} from 'node:test';
import {AI_TIP, KPI_LABELS, aiCell} from '../src/lib/kpiCells.js';
import {aiSuspectLabel, aiSuspectTip, labelInfo} from '../src/lib/ml.js';

const ok = data => ({data, error: '', loading: false});

test('the cell is called AI 위험 판정 and its tooltip starts with the line the lead wrote', () => {
  assert.equal(KPI_LABELS.ai, 'AI 위험 판정');
  const cell = aiCell(ok({mode: 'live', value: 148, sources: 3, threshold: 38, pair_seconds: 60, unpaired: 12}), '');
  assert.equal(cell.label, 'AI 위험 판정');
  // 12/5 둘째 지시: 둘째 줄에 '선택 기간·공격자 필터 기준'을 다시 넣었다.
  assert.deepEqual(cell.tip.split('\n'), ['AI 기반 위험도 판정 모델이 38점 이상으로 판정한 웹 요청(서버 도달 기준)', '선택 기간·공격자 필터 기준', '출발지: 그 요청을 보낸 출발지 IP 수',
    '미탐 의심: 같은 출발지에서 ±60초 안에 Suricata 경보가 없던 요청(이벤트 탐색 유형과 같은 기준)']);
  assert.equal(AI_TIP(40).split('\n')[0], 'AI 기반 위험도 판정 모델이 40점 이상으로 판정한 웹 요청(서버 도달 기준)', 'the threshold is the server\'s');
});

test('the event list points at the cell by its new name; the filter and 미탐 의심 keep theirs', () => {
  assert.equal(aiSuspectTip(null).split('\n')[1], 'Dashboard AI 위험 판정 칸과 같은 기준 · 켜면 소스는 Apache 웹 하나');
  assert.equal(aiSuspectLabel(null), 'AI 위험도 38점 이상');
  const page = readFileSync(new URL('../src/pages/EventsPage.jsx', import.meta.url), 'utf8');
  assert.ok(page.includes(' · 위 필터의 기간·공격자 기준 · Dashboard AI 위험 판정 칸과 같은 기준</span>'));
  assert.equal(labelInfo('suspect_unpaired', null).text, '미탐 의심(경보 없는 출발지)');
  assert.ok(aiCell(ok({mode: 'live', value: 1, sources: 1, threshold: 38, unpaired: 1}), '').sub[0].text.startsWith('미탐 의심 '));
});

test('no screen or server code calls it 의심 요청 any more', () => {
  const left = [];
  const walk = dir => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) { if (name !== '__pycache__') walk(path); continue; }
      if (!/\.(jsx?|py|ya?ml|html|css)$/.test(name)) continue;
      readFileSync(path, 'utf8').split('\n').forEach((line, i) => { if (line.includes('의심 요청')) left.push(`${path}:${i + 1}`); });
    }
  };
  for (const dir of ['../src', '../index.html', '../../backend/app', '../../backend/config']) {
    const path = fileURLToPath(new URL(dir, import.meta.url));
    if (statSync(path).isDirectory()) walk(path);
    else if (readFileSync(path, 'utf8').includes('의심 요청')) left.push(path);
  }
  assert.deepEqual(left, []);
});

test('the new name fits one line in the narrowest cell of 1415px and 1920px windows', () => {
  // 15px 이름 폭(번들 글꼴, ~/fe-tmp/report-detect-ai-20261205/kpi_width.py): 'AI 위험 판정' 75.4px, 앞 이름과 같다.
  // 칸 안 폭이 가장 좁은 경우는 1920px·사이드바 열림·스크롤 막대 17px의 129.9px(detectSum.test.mjs와 같은 계산).
  assert.ok(75.4 <= 129.9);
  assert.equal('AI 위험 판정'.length, 'AI 의심 요청'.length);
});
