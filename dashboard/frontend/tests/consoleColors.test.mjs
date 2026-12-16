// Console colors (2026-12-01). The grounds and lines that were plain values in the rules are tokens, each with the
// value it replaced. The color sets that were tried behind an address key (?skin=a|b|c) are gone: one look, no key.
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {test} from 'node:test';
import {TOOLTIP_STYLE} from '../src/lib/format.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const bare = text => text.replace(/\/\*[\s\S]*?\*\//g, '');
const tokensCss = bare(read('../src/styles/tokens.css'));
const tokens = Object.fromEntries([.../(--[a-z0-9-]+):\s*([^;]+);/g[Symbol.matchAll](/:root \{([^}]*)\}/.exec(tokensCss)[1])].map(m => [m[1], m[2].trim()]));

// style.css without the intro block (the intro keeps its own colors), and the other console sheets
const style = bare(read('../src/style.css')).split('\n');
const introStart = style.findIndex(line => line.startsWith('.intro {'));
let introEnd = style.findLastIndex(line => /\.intro\b/.test(line));
while (style[introEnd].trim() !== '}') introEnd += 1;
const consoleCss = [...style.slice(0, introStart), ...style.slice(introEnd + 1)].join('\n')
  + bare(read('../src/styles/shell.css')) + bare(read('../src/styles/mdr.css')) + bare(read('../src/styles/tickets.css'));

test('tokens: the sixteen of the design directive are what they were; the new ones hold the plain values they replaced', () => {
  assert.deepEqual(tokens, {
    '--bg': '#000000', '--panel-bg': '#03070bd9', '--panel-border': '#1f5f73', '--radius': '3px', '--radius-panel': 'var(--radius)',
    '--text-1': '#f1f5f9', '--text-2': '#94a3b8', '--text-3': '#64748b', '--sep': '#475569', '--num': '#38bdf8', '--accent': '#22d3ee',
    '--btn-bg': '#06222b', '--danger': '#f43f5e', '--gutter': '28px', '--reading-width': '760px',
    '--font-body': "'Noto Sans KR', system-ui, sans-serif", '--font-mono': "'Roboto Mono', ui-monospace, monospace",
    '--surface': '#03070b', '--surface-raised': '#05090f', '--well': '#000', '--line': '#1e293b', '--track': '#0f172a',
    // 12/4: warn은 콘솔이 값으로 쓰던 주황, ok는 켜짐·연결됨의 초록(사이드바 SIEM 줄, 자동 갱신 점).
    '--warn': '#e2a23b', '--ok': '#34d399',
  });
});

test('the console sheets hold no plain ground or line color any more: only shadows, meaning colors and the accent family', () => {
  assert.ok(introStart > 0 && introEnd > introStart);
  for (const plain of ['#000', '#000000', '#03070b', '#05090f', '#1e293b', '#1f5f73', '#0f172a']) {
    assert.ok(!new RegExp(plain + '(?![0-9a-f])', 'i').test(consoleCss), `${plain} is a token now`);
  }
  for (const token of ['--surface', '--surface-raised', '--well', '--line', '--track', '--radius-panel']) assert.ok(consoleCss.includes(`var(${token})`), token);
  assert.match(consoleCss, /\.panel \{[^}]*border: 1px solid var\(--panel-border\); border-radius: var\(--radius-panel\); background: var\(--panel-bg\);/);
  assert.match(consoleCss, /\.console-head \{[^}]*background: var\(--console-ground\);/);
  assert.ok(consoleCss.includes('#0a3340'), 'the main button\'s hover is of the accent family and stays a value');
  assert.ok(/#000c/.test(consoleCss), 'shadows stay as they are');
});

test('no color set behind an address key: nothing reads ?skin, no rule waits for a mark on the document', () => {
  for (const gone of ['../src/lib/skin.js', '../src/styles/skin.css']) assert.ok(!existsSync(new URL(gone, import.meta.url)), gone);
  const sources = ['../src/main.jsx', '../src/App.jsx', '../src/lib/mapQuery.js', '../src/lib/filters.js', '../src/style.css', '../src/styles/tokens.css', '../src/styles/shell.css', '../src/styles/motion.css', '../src/styles/login.css'];
  for (const file of sources) assert.ok(!/skin/i.test(read(file)), file);
  assert.match(read('../src/main.jsx'), /import '\.\/styles\/shell\.css';\nimport '\.\/styles\/motion\.css';\nimport App from '\.\/App';\n\ncreateRoot\(/);
});

test('the chart tooltip is a plate like the menus; the series colors are untouched', () => {
  assert.deepEqual(TOOLTIP_STYLE, {background: 'var(--surface)', border: '1px solid var(--panel-border)', borderRadius: 'var(--radius)'});
  const format = read('../src/lib/format.js');
  assert.match(format, /snort: '#3FA7B5', suricata: '#E2A23B', apache: '#B5653A', pass: '#8B6FB0', block: '#E07B39'/);
  assert.match(format, /VERDICT_COLORS = \{Drop: '#F43F5E', wDrop: '#E2A23B', alert: '#64748B'\}/);
});

// ── The console's ground, and what lets it through (2026-12-01) ─────────────────────────────────────────────────────
const styleCss = bare(read('../src/style.css')), shellCss = bare(read('../src/styles/shell.css'));
const consoleRule = /(?:^|\n)\.console \{([^}]*)\}/.exec(styleCss)[1];
// 12/3: the ground and the box plate are defined once for the console and the intro (앞에는 .console 규칙 안에 있었다).
const sharedRule = /(?:^|\n)\.console, \.intro \{([^}]*)\}/.exec(styleCss)[1];
const groundText = /--console-ground:\s*([^;]+);/.exec(sharedRule)[1].replace(/\s+/g, ' ').trim();
const LAYERS = [
  // the left glow: 92% at its centre, lowered from full so that Drop red holds 4.5:1 on the folded sidebar (2026-12-01)
  'radial-gradient(ellipse 48vw 62vh at 0% 54%, rgb(30 66 185 / .92) 0%, rgb(30 66 185 / .22) 70%, rgb(30 66 185 / 0) 100%) fixed',
  'radial-gradient(ellipse 55vw 75vh at 100% 40%, rgb(8 58 112 / .95) 0%, rgb(6 54 98 / .5) 50%, rgb(6 54 98 / 0) 100%) fixed',
  'radial-gradient(ellipse 30vw 22vh at 55% 100%, rgb(14 44 48 / .75) 0%, rgb(14 44 48 / 0) 100%) fixed',
  '#000a14',
];

test('the console ground: the four layers as given, top to bottom, fixed to the window, with no address key; shared with the intro since 12/3', () => {
  assert.equal(groundText, LAYERS.join(', '));
  assert.match(consoleRule, /min-height: 100vh; background: var\(--console-ground\);/);
  // the two bands that stay at the top carry the same ground, fixed the same way: nothing shows through and no seam shows
  assert.match(styleCss, /\.console-head \{ position: sticky; top: 64px; z-index: 4; padding: 18px 0 10px; background: var\(--console-ground\); \}/);
  assert.match(shellCss, /\.topbar \{ position: sticky; top: 0; z-index: 5; height: 64px; padding: 8px var\(--gutter\) 8px 0; background: var\(--console-ground\); \}/);
  // 12/3: 앞에는 3곳(콘솔·상단 띠·제목 줄)이었고 인트로 화면이 넷째가 됐다.
  assert.equal((styleCss + shellCss).match(/var\(--console-ground\)/g).length, 4, 'the console, its top band, its title row, and the intro');
  // not the document's: the intro and the login screen are on the plain black they had
  assert.match(styleCss, /^:root \{[^}]*background: var\(--bg\);/);
  assert.match(styleCss, /\nbody \{ margin: 0; background: var\(--bg\); \}/);
  assert.equal(tokens['--bg'], '#000000');
  assert.match(bare(read('../src/styles/login.css')), /\.login \{[^}]*min-height: 100vh; background: #000; \}/);
  // 12/3: 인트로도 같은 바탕을 쓴다(앞에는 '인트로는 쓰지 않음'을 확인했다). 값은 한 곳에만 있다.
  assert.match(style.slice(introStart, introEnd + 1).join('\n'), /overflow: hidden; background: var\(--console-ground\); \}/, 'the intro paints its screen with it');
  assert.equal(styleCss.match(/--console-ground:/g).length, 1, 'defined once');
  assert.ok(!/blur|backdrop-filter|filter\s*:/.test(consoleRule + sharedRule), 'nothing is blurred');
  assert.ok(!/animation|transition/.test(consoleRule + sharedRule), 'the ground is still');
});

test('panels and the folded sidebar let the ground through at 62%; the open plate, the modal, the path map, borders and corners are what they were', () => {
  assert.match(sharedRule, /--panel-bg: rgb\(3 7 11 \/ \.62\);/);          // 12/3: the console's and the intro's (앞에는 consoleRule)
  assert.equal(tokens['--panel-bg'], '#03070bd9', 'outside the console (the login screen\'s error box) the token keeps its value');
  assert.match(shellCss, /\.sidebar \{[^}]*border: 1px solid var\(--panel-border\); border-radius: 12px; background: var\(--panel-bg\); \}/);
  assert.match(shellCss, /\.sidebar::before \{[^}]*border: 1px solid var\(--panel-border\); border-radius: 12px; background: var\(--surface\);/);
  assert.match(consoleCss, /\.modal \{[^}]*border: 1px solid var\(--panel-border\); border-radius: var\(--radius-panel\); background: var\(--surface\); \}/);
  assert.match(consoleCss, /\.path-map \{[^}]*border: 1px solid var\(--line\); border-radius: var\(--radius\); background: var\(--well\); \}/);
  assert.deepEqual([tokens['--panel-border'], tokens['--radius'], tokens['--radius-panel'], tokens['--surface'], tokens['--well'], tokens['--line']], ['#1f5f73', '3px', 'var(--radius)', '#03070b', '#000', '#1e293b']);
});

// WCAG contrast of text over the ground as a browser draws it: each layer is evaluated at a point of the window
// (premultiplied interpolation between stops) and laid over the ones under it; then the 62% fill over that.
const colorOf = text => { const m = /rgb\((\d+) (\d+) (\d+)(?: \/ ([\d.]+))?\)/.exec(text); return [+m[1], +m[2], +m[3], m[4] === undefined ? 1 : +m[4]]; };
const glows = LAYERS.slice(0, 3).map(text => {
  const m = /^radial-gradient\(ellipse ([\d.]+)vw ([\d.]+)vh at ([\d.]+)% ([\d.]+)%, (.*)\) fixed$/.exec(text);
  return {rx: m[1] / 100, ry: m[2] / 100, cx: m[3] / 100, cy: m[4] / 100, stops: m[5].split(/, (?=rgb)/).map(s => { const k = /^(rgb\([^)]*\)) ([\d.]+)%$/.exec(s); return [k[2] / 100, colorOf(k[1])]; })};
});
const glowAt = ({rx, ry, cx, cy, stops}, x, y, w, h) => {
  const t = Math.hypot((x - cx * w) / (rx * w), (y - cy * h) / (ry * h));
  if (t >= stops.at(-1)[0]) return stops.at(-1)[1];
  let i = 0;
  while (t > stops[i + 1][0]) i += 1;
  const f = (t - stops[i][0]) / (stops[i + 1][0] - stops[i][0]), a = stops[i][1], b = stops[i + 1][1], alpha = a[3] + (b[3] - a[3]) * f;
  return alpha === 0 ? [0, 0, 0, 0] : [0, 1, 2].map(k => (a[k] * a[3] + (b[k] * b[3] - a[k] * a[3]) * f) / alpha).concat(alpha);
};
const lay = ([r, g, b, a], under) => [r, g, b].map((v, i) => a * v + (1 - a) * under[i]);
const hex = text => [1, 3, 5].map(i => parseInt(text.slice(i, i + 2), 16));
const groundAt = (x, y, w, h) => [...glows].reverse().reduce((under, glow) => lay(glowAt(glow, x, y, w, h), under), hex(LAYERS[3]));
const channel = v => { const c = v / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
const luminance = ([r, g, b]) => 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
const fill = colorOf(/--panel-bg: ([^;]+);/.exec(sharedRule)[1]);
const filled = (x, y, w, h) => lay(fill, groundAt(x, y, w, h));

test('Drop red over the ground (calculated): 4.5:1 or more on the folded sidebar and on every box, in a window up to 2560px wide', () => {
  const red = hex(tokens['--danger']);
  assert.equal(tokens['--danger'], '#f43f5e', 'the meaning color is not what was changed: the left glow was');
  const near = (value, expected) => assert.ok(Math.abs(value - expected) < 0.006, `${value.toFixed(3)} is not ${expected}`);
  // the left glow is centred on the window's left edge at 54% of its height: that row is the brightest
  const on = (x, w, h = w * 9 / 16) => contrast(red, filled(x, 0.54 * h, w, h));
  // the folded sidebar is 12px to 68px from the left edge; a box begins at 80px (the rail's 56px and 12px on each side)
  for (const w of [1280, 1415, 1920, 2560]) {
    for (const x of [12, 40, 68]) assert.ok(on(x, w) >= 4.5, `the sidebar at ${x}px in a ${w}px window: ${on(x, w).toFixed(3)}`);
    assert.ok(on(80, w) >= 4.5, `the leftmost box's edge in a ${w}px window: ${on(80, w).toFixed(3)}`);
  }
  // the reported values. 1920 by 1080:
  near(on(12, 1920), 4.51);                                    // sidebar, left edge (4.40 with the glow at full)
  near(on(68, 1920), 4.59);                                    // sidebar, right edge (4.49)
  near(on(80, 1920), 4.61);                                    // the leftmost box's left edge (4.51)
  near(on(960, 1920), 5.44);                                   // the middle of the window: no glow under it
  near(contrast(red, filled(1920 - 28, 0.4 * 1080, 1920, 1080)), 4.82);   // the right glow at its strongest
  // 2560 by 1440: the same pixels are nearer the glow's centre
  near(on(12, 2560), 4.50);
  near(on(80, 2560), 4.58);                                    // (4.48)
  // wider still it is at the line: 4.50 on the sidebar's left edge and 4.55 on the box in a 3840px window
  near(on(12, 3840), 4.50);
  near(on(80, 3840), 4.55);
  // the other colors where a box is brightest: the oranges and every text color hold 4.5
  const edge = filled(80, 0.54 * 1080, 1920, 1080);
  for (const [name, text] of Object.entries({'block orange': '#e07b39', 'warning orange': '#e2a23b', '--text-1': tokens['--text-1'], '--text-2': tokens['--text-2'], '--num': tokens['--num'], '--accent': tokens['--accent']})) {
    assert.ok(contrast(hex(text), edge) >= 4.5, `${name} on a box`);
  }
  for (const name of ['--text-1', '--text-2', '--accent']) assert.ok(contrast(hex(tokens[name]), filled(12, 0.54 * 1080, 1920, 1080)) >= 4.5, `${name} on the sidebar`);
});

test('the faintest text color is raised on the console only: 4.5:1 or more over the left glow, where the token\'s value fell to 3.5', () => {
  assert.match(consoleRule, /--text-3: #8b9aab;/);
  assert.equal(tokens['--text-3'], '#64748b', 'the token keeps its value: the login screen and the document are as they were');
  assert.equal((styleCss + shellCss + bare(read('../src/styles/mdr.css')) + bare(read('../src/styles/tickets.css')) + bare(read('../src/styles/login.css'))).match(/--text-3:/g).length, 2, 'set in two places only: the console and the intro (its own, as before)');
  assert.match(style.slice(introStart, introEnd + 1).join('\n'), /--text-3: #8b9aab;/, 'the intro already used this value over its globe');
  const raised = hex(/--text-3: (#[0-9a-f]{6});/.exec(consoleRule)[1]), old = hex(tokens['--text-3']);
  const near = (value, expected) => assert.ok(Math.abs(value - expected) < 0.006, `${value.toFixed(3)} is not ${expected}`);
  for (const w of [1280, 1920, 2560, 3840]) for (const x of [12, 80, 256, w / 2]) {
    const ratio = contrast(raised, filled(x, 0.54 * w * 9 / 16, w, w * 9 / 16));
    assert.ok(ratio >= 4.5, `${x}px in a ${w}px window: ${ratio.toFixed(2)}`);
  }
  near(contrast(raised, filled(80, 0.54 * 1080, 1920, 1080)), 5.89);   // the leftmost box's edge
  near(contrast(raised, filled(12, 0.54 * 1080, 1920, 1080)), 5.76);   // the folded sidebar
  near(contrast(raised, filled(960, 0.54 * 1080, 1920, 1080)), 6.95);  // the middle of the window
  // what it replaced: 4.27 on the old panel over black, 3.55 on the leftmost box now
  near(contrast(old, lay([3, 7, 11, 0xd9 / 255], [0, 0, 0])), 4.27);
  near(contrast(old, filled(80, 0.54 * 1080, 1920, 1080)), 3.55);
});

test('chart axis labels take the raised color on the console only; the series and meaning colors and the intro\'s own rule are untouched', () => {
  // 12/3 글자 크기: 축 글자 크기도 이 규칙에서 콘솔 단계로 정한다(앞에는 색만 있었다).
  assert.match(styleCss, /\n\.console \.recharts-cartesian-axis-tick-value \{ fill: var\(--text-3\); font-size: var\(--fs-11\); \}/);
  assert.match(consoleRule, /--text-3: #8b9aab;/, 'so the labels are #8b9aab, one value in one place');
  const all = styleCss + shellCss + bare(read('../src/styles/mdr.css')) + bare(read('../src/styles/tickets.css')) + bare(read('../src/styles/login.css'));
  assert.deepEqual(all.match(/[^{}]*recharts[^{}]*\{[^{}]*\}/g).map(rule => rule.trim()),
    ['.console .recharts-cartesian-axis-tick-value { fill: var(--text-3); font-size: var(--fs-11); }', '.intro .recharts-cartesian-axis-tick-value { fill: var(--hud-tick); }'], 'one rule for the console, the intro\'s as it was, none for the login screen');
  // the charts are shared with the intro and write their colors as attributes: those values are what they were
  const format = read('../src/lib/format.js');
  assert.match(format, /CHART = \{snort: '#3FA7B5', suricata: '#E2A23B', apache: '#B5653A', pass: '#8B6FB0', block: '#E07B39', other: '#64748B', tick: '#64748B', grid: '#1E293B'\}/);
  assert.match(format, /VERDICT_COLORS = \{Drop: '#F43F5E', wDrop: '#E2A23B', alert: '#64748B'\}/);
  assert.match(format, /SEVERITY_COLORS = \{Critical: '#F43F5E', High: '#E07B39', Medium: '#FACC15', Low: '#64748B'\}/);
  assert.match(read('../src/components/Charts.jsx'), /const tick = \{fill: CHART\.tick, fontSize: 11\};/);
  // 11px labels are small text: 4.5:1. Over the left glow, on the leftmost box (1920 by 1080): 5.89 at its edge, 5.92
  // where its content begins; 3.55 and 3.58 with the attribute's own color. In a window up to 3840px wide, 5.8 or more.
  const label = hex(/--text-3: (#[0-9a-f]{6});/.exec(consoleRule)[1]), was = hex('#64748b');
  const near = (value, expected) => assert.ok(Math.abs(value - expected) < 0.006, `${value.toFixed(3)} is not ${expected}`);
  const box = (x, w) => filled(x, 0.54 * w * 9 / 16, w, w * 9 / 16);
  near(contrast(label, box(80, 1920)), 5.89);
  near(contrast(label, box(101, 1920)), 5.92);
  near(contrast(label, box(960, 1920)), 6.95);
  near(contrast(was, box(80, 1920)), 3.55);
  near(contrast(was, box(101, 1920)), 3.58);
  near(contrast(was, box(960, 1920)), 4.20);
  for (const w of [1280, 1415, 1920, 2560, 3840]) for (const x of [80, 101, 256]) assert.ok(contrast(label, box(x, w)) >= 5.8, `${x}px in a ${w}px window: ${contrast(label, box(x, w)).toFixed(2)}`);
  // inside a modal the charts stand on the opaque plate: far above the line
  assert.ok(contrast(label, hex(tokens['--surface'])) >= 6.9);
});
