// 화면·보고서·내보내기 문구에는 제품 이름(CrowdStrike Falcon)만 쓴다(2026-12-04 팀장 지시). 업체 이름('SK쉴더스' 등)과
// 'SK 분석가'·'MDR 관제' 같은 말은 화면에 내지 않는다. 코드 주석·변수 이름은 그대로 두므로 주석은 검사에서 뺀다.
import assert from 'node:assert/strict';
import {readdirSync, readFileSync} from 'node:fs';
import {test} from 'node:test';

const WORDS = /SK\s?쉴더스|SK\s?분석가|MDR\s?관제|Shieldus/i;
const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const sources = (dir = new URL('../src/', import.meta.url)) => readdirSync(dir, {withFileTypes: true}).flatMap(entry => {
  const url = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir);
  return entry.isDirectory() ? sources(url) : /\.(js|jsx|css|html)$/.test(entry.name) ? [url] : [];
});

test('no screen text names the service company or its people: only the product name', () => {
  const left = [];
  for (const url of [...sources(), new URL('../index.html', import.meta.url)]) {
    readFileSync(url, 'utf8').split('\n').forEach((line, i) => {
      const code = line.replace(/\/\/.*$/, '').replace(/\{\/\*.*?\*\/\}/g, '').replace(/\/\*.*?\*\//g, '');
      if (/^\s*(\*|\/\*)/.test(code)) return;
      if (WORDS.test(code)) left.push(`${url.pathname.split('/frontend/')[1]}:${i + 1}`);
    });
  }
  assert.deepEqual(left, []);
});

test('the reports and exports the server writes name no service company either', () => {
  for (const file of ['ticket_report.py', 'ticket_pdf.py', 'ticket_labels.py', 'daily_report.py', 'daily_routes.py', 'ml_routes.py']) {
    assert.doesNotMatch(read(`../../backend/app/${file}`), WORDS, file);
  }
});

test('the MDR screen and the MDR form say CrowdStrike Falcon', () => {
  assert.ok(read('../src/pages/MdrDetectionsPage.jsx').includes('<Panel title="단말 탐지(MDR)" subtitle="CrowdStrike Falcon · fiveeyes_mdr · 시각 KST">'));
  assert.ok(read('../src/components/MdrForm.jsx').includes('<p className="form-note mdr-origin">CrowdStrike Falcon</p>'));
});
