// 인트로 화면 색을 콘솔과 맞춤(2026-12-03, 팀장 지시 8). 바탕은 콘솔과 한 정의, 별 캔버스는 바탕을 칠하지 않고,
// 지구본·평면도의 바다·육지 칠만 남색 계열·불투명도 0.8, 인트로 박스는 콘솔 박스와 같은 변수.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {DARK, NAVY, SEA_LAND_ALPHA} from '../src/lib/mapDraw.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const bare = text => text.replace(/\/\*[\s\S]*?\*\//g, '');
const hex = text => [1, 3, 5].map(i => parseInt(text.slice(i, i + 2), 16));
const css = bare(read('../src/style.css'));
const intro = css.slice(css.indexOf('\n.intro {') + 1, css.indexOf('textarea {'));   // the intro's own block, not the shared rule

test('8: the sea and land fills are the old blue-grey turned navy by R×0.72, G×1.05+3, B×1.6+8', () => {
  const before = {oceanLight: '#3A4756', oceanMid: '#1B2430', oceanEdge: '#0A0F15', flatOcean: '#0D141C', land: '#121A23'};
  for (const [key, old] of Object.entries(before)) assert.deepEqual(hex(DARK[key]), NAVY(hex(old)), key);
  assert.deepEqual(Object.fromEntries(Object.keys(before).map(key => [key, hex(DARK[key])])),
    {oceanLight: [42, 78, 146], oceanMid: [19, 41, 85], oceanEdge: [7, 19, 42], flatOcean: [9, 24, 53], land: [13, 30, 64]});
  // 지시의 예: 밝은 쪽 29,37,45 → 약 21,42,80 / 어두운 쪽 8,10,13 → 약 6,14,29
  assert.deepEqual(NAVY([29, 37, 45]), [21, 42, 80]);
  assert.deepEqual(NAVY([8, 10, 13]), [6, 14, 29]);
  assert.equal(SEA_LAND_ALPHA, 0.8);
});

test('8: lines, labels, the atmosphere and the shading keep their colours and opacities', () => {
  assert.deepEqual(
    [DARK.coastLit, DARK.coastMid, DARK.coastDark, DARK.coast, DARK.border, DARK.atmosphere, DARK.rim, DARK.lab, DARK.labOffline, DARK.labText,
     DARK.simNumber, DARK.simTag, DARK.region, DARK.shadeMid, DARK.shadeEdge, DARK.specular, DARK.landShadow, DARK.haze],
    ['rgba(170,188,208,.78)', 'rgba(143,163,184,.6)', 'rgba(143,163,184,.28)', 'rgba(143,163,184,.6)', 'rgba(143,163,184,.16)', '79,163,199',
     'rgba(79,163,199,.22)', '#22D3EE', '#94A3B8', '#CBD5E1', 'rgba(255,255,255,.62)', 'rgba(226,162,59,.8)', 'rgba(255,255,255,.8)',
     'rgba(0,0,0,.5)', 'rgba(0,0,0,.82)', '255,255,255', 'rgba(0,0,0,.7)', '30,60,82']);
  assert.ok(!('sky' in DARK), 'no colour for a painted sky');
});

test('8: the sky canvas paints no ground: it is cleared, then the faint haze and the stars as before', () => {
  const stage = read('../src/lib/mapStage.js');
  const sky = stage.slice(stage.indexOf('  drawSky() {'), stage.indexOf('  /** Name sprites need'));
  assert.ok(!/DARK\.sky|fillRect\(0, 0, w, h\);\n\s*const haze/.test(sky));
  assert.match(sky, /c\.clearRect\(0, 0, w, h\);\n\s*const haze = c\.createRadialGradient/);
  assert.match(sky, /haze\.addColorStop\(1, `rgba\(\$\{DARK\.haze\},\.18\)`\);/);
  assert.match(sky, /drawStars\(c, w, h, STARS\);/);
});

test('8: the globe fills its sea and its land at 0.8 and keeps the atmosphere outside the sphere only', () => {
  const globe = read('../src/lib/globeRenderer.js');
  assert.match(globe, /b\.clip\('evenodd'\);\n\s*for \(const \[ox, oy, inner, outer, alpha\] of/);
  assert.match(globe, /b\.restore\(\);\n\s*const ocean = b\.createRadialGradient/);
  assert.match(globe, /b\.fillStyle = ocean;\n\s*b\.globalAlpha = SEA_LAND_ALPHA;\n\s*b\.beginPath\(\);\n\s*b\.arc\(half, half, r, 0, Math\.PI \* 2\);\n\s*b\.fill\(\);\n\s*b\.globalAlpha = 1;/);
  assert.match(globe, /c\.fillStyle = DARK\.land;\n\s*c\.globalAlpha = SEA_LAND_ALPHA;\n\s*c\.fill\(land\);\n\s*c\.globalAlpha = 1;\n\s*c\.strokeStyle = coast;/);
  assert.equal(globe.split('globalAlpha = SEA_LAND_ALPHA').length - 1, 2, 'the sea and the land only');
});

test('8: the flat map fills its sea and its land at 0.8; it paints nothing outside the map', () => {
  const flat = read('../src/lib/flatRenderer.js');
  assert.match(flat, /b\.fillStyle = DARK\.flatOcean;\n\s*b\.globalAlpha = SEA_LAND_ALPHA;\n\s*b\.fill\(\);\n\s*b\.globalAlpha = 1;/);
  assert.match(flat, /b\.fillStyle = DARK\.land;\n\s*b\.globalAlpha = SEA_LAND_ALPHA;\n\s*b\.fill\(\);\n\s*b\.globalAlpha = 1;/);
  assert.equal(flat.split('globalAlpha = SEA_LAND_ALPHA').length - 1, 2);
  assert.ok(!/fillRect\(0, 0/.test(flat), 'the sea is the map outline (SPHERE), not the screen');
});

test('8: the intro\'s ground is the console\'s, one definition; its boxes take the console box\'s plate and line, 1px', () => {
  assert.match(css, /\n\.console, \.intro \{\n\s*--console-ground:[^}]*--panel-bg: rgb\(3 7 11 \/ \.62\);\n\}/);
  assert.equal(css.match(/--console-ground:/g).length, 1);
  assert.match(intro, /^\.intro \{[^}]*overflow: hidden; background: var\(--console-ground\); \}/);
  assert.ok(!/#04070b/i.test(intro), 'no colour of its own for the ground');
  assert.ok(!/--panel-border:|--panel-bg:/.test(intro.slice(0, intro.indexOf('}'))), 'the intro does not redefine the box variables');
  assert.match(intro, /\n\.hud-panel \{ min-width: 0; padding: 10px 14px 12px; border: 1px solid var\(--panel-border\); border-radius: var\(--radius\); background: var\(--panel-bg\); \}/);
  assert.match(css, /\n\.panel \{ min-width: 0; padding: 20px; border: 1px solid var\(--panel-border\);[^}]*background: var\(--panel-bg\); \}/);
  // the help panel keeps the intro's own line, which it had through --panel-border until now
  assert.match(intro, /\n\.hud-help \{[^}]*border: 1px solid var\(--hud-border\);/);
});

// ── 9. AI 블록 배경 ────────────────────────────────────────────────────────────────────────────────────────────────
test('9: the AI blocks take the console box\'s plate and line', () => {
  assert.match(css, /\n\.ml-block \{ margin: 10px 0; padding: 10px 12px; border: 1px solid var\(--panel-border\); border-radius: var\(--radius\); background: var\(--panel-bg\); \}/);
  assert.ok(!/\.ml-block \{[^}]*var\(--sep\)/.test(css));
  // the three places that draw one: the event detail's AI block, the ticket detail's AI panel, the same-source record
  const sources = {'../src/components/AiPanel.jsx': 2, '../src/components/AiSourceDialog.jsx': 1};
  for (const [file, n] of Object.entries(sources)) assert.equal(read(file).split('className="ml-block"').length - 1, n, file);
  for (const file of ['../src/components/MdrForm.jsx', '../src/pages/DetectionsPage.jsx', '../src/pages/MdrDetectionsPage.jsx', '../src/components/TicketForm.jsx']) {
    assert.ok(!read(file).includes('ml-block'), `${file}: no AI block`);
  }
});
