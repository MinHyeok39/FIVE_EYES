// 발표 캡처 수치 정리(12/2): SSRF·SSTI 유형의 색, 공격자 현황의 경보 출발지 줄.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {TYPE_COLORS, typeColor} from '../src/lib/format.js';
import {REST_COLOR} from '../src/lib/consoleCharts.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const rgb = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));
const luminance = hex => rgb(hex).map(v => v / 255).map(v => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((a, v, i) => a + v * [0.2126, 0.7152, 0.0722][i], 0);
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
const distance = (a, b) => Math.hypot(...rgb(a).map((v, i) => v - rgb(b)[i]));

test('SSRF and SSTI have colours of their own: told apart from every other type, and clear on the dark panels', () => {
  assert.equal(typeColor('SSRF'), '#2DD4BF');
  assert.equal(typeColor('SSTI'), '#A3E635');                    // 보라(#A78BFA)는 RFI / Command Injection과 가까워 연두로
  assert.equal(typeColor('Brute Force'), '#4ADE80');             // 연두를 내주고 경로 맵 '로그인·무차별 대입' 묶음 색으로
  assert.match(read('../../backend/config/rules.yaml'), /id: auth, label: 로그인·무차별 대입, color: "#4ADE80", types: \[Brute Force\]/);
  const others = Object.entries(TYPE_COLORS).filter(([name]) => name !== 'SSRF' && name !== 'SSTI');
  const closest = Math.min(...others.flatMap(([, a], i) => others.slice(i + 1).map(([, b]) => distance(a, b))));   // 기존 유형끼리 가장 가까운 두 색
  for (const name of ['SSRF', 'SSTI']) {
    for (const [other, color] of [...others, ['rest', REST_COLOR], [name === 'SSRF' ? 'SSTI' : 'SSRF', TYPE_COLORS[name === 'SSRF' ? 'SSTI' : 'SSRF']]]) {
      assert.ok(distance(TYPE_COLORS[name], color) >= closest, `${name} vs ${other}`);       // 기존 색들 사이보다 가깝지 않다
    }
    for (const ground of ['#000000', '#0F172A', '#1E293B']) assert.ok(contrast(TYPE_COLORS[name], ground) >= 4.5, `${name} on ${ground}`);
  }
  const colors = Object.values(TYPE_COLORS).map(c => c.toUpperCase());
  assert.equal(new Set(colors).size, colors.length, '모든 유형 색이 서로 다르다');
  assert.ok(!colors.includes(REST_COLOR.toUpperCase()));
  for (const [name, color] of Object.entries(TYPE_COLORS)) assert.match(color, /^#[0-9A-F]{6}$/, name);
});

test('attacker status: the Victim reply line and the other-source line come from one count, and the other line hides at 0', () => {
  const source = read('../src/pages/OverviewPage.jsx');
  assert.ok(source.includes('Victim 응답 경보<b>{`${num(d.alert_sources.victim)} / ${num(d.alert_sources.total)}`}</b>'));
  assert.ok(source.includes('{d.alert_sources?.other > 0 && <div className="attacker-nat"') && source.includes('기타 출발지<b>{`${num(d.alert_sources.other)} / ${num(d.alert_sources.total)}`}</b>'));
  assert.ok(source.includes('d.alert_sources ? `${num(d.alert_sources.nat_unknown)} / ${num(d.alert_sources.total)}`'), 'the NAT line reads the same count');
});
