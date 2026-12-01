// Console colors (2026-12-01). Step 1: the grounds and lines that were plain values in the rules are tokens now, each
// with the value it replaced, so the screen without a skin is what it was.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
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
    '--bg': '#000000', '--panel-bg': '#03070bd9', '--panel-border': '#1f5f73', '--radius': '3px', '--radius-panel': 'var(--radius)', '--radius-card': 'var(--radius)',
    '--text-1': '#f1f5f9', '--text-2': '#94a3b8', '--text-3': '#64748b', '--sep': '#475569', '--num': '#38bdf8', '--accent': '#22d3ee',
    '--btn-bg': '#06222b', '--danger': '#f43f5e', '--gutter': '28px', '--reading-width': '760px',
    '--font-body': "'Noto Sans KR', system-ui, sans-serif", '--font-mono': "'Roboto Mono', ui-monospace, monospace",
    '--surface': '#03070b', '--surface-raised': '#05090f', '--well': '#000', '--line': '#1e293b', '--track': '#0f172a',
  });
});

test('the console sheets hold no plain ground or line color any more: only shadows, meaning colors and the accent family', () => {
  assert.ok(introStart > 0 && introEnd > introStart);
  for (const plain of ['#000', '#000000', '#03070b', '#05090f', '#1e293b', '#1f5f73', '#0f172a']) {
    assert.ok(!new RegExp(plain + '(?![0-9a-f])', 'i').test(consoleCss), `${plain} is a token now`);
  }
  for (const token of ['--surface', '--surface-raised', '--well', '--line', '--track', '--radius-panel']) assert.ok(consoleCss.includes(`var(${token})`), token);
  assert.match(consoleCss, /\.panel \{[^}]*border: 1px solid var\(--panel-border\); border-radius: var\(--radius-panel\); background: var\(--panel-bg\);/);
  assert.match(consoleCss, /\.console-head \{[^}]*background: var\(--bg\);/);
  assert.ok(consoleCss.includes('#0a3340'), 'the main button\'s hover is of the accent family and stays a value');
  assert.ok(/#000c/.test(consoleCss), 'shadows stay as they are');
});

test('the chart tooltip is a plate like the menus; the series colors are untouched', () => {
  assert.deepEqual(TOOLTIP_STYLE, {background: 'var(--surface)', border: '1px solid var(--panel-border)', borderRadius: 'var(--radius)'});
  const format = read('../src/lib/format.js');
  assert.match(format, /snort: '#3FA7B5', suricata: '#E2A23B', apache: '#B5653A', pass: '#8B6FB0', block: '#E07B39'/);
  assert.match(format, /VERDICT_COLORS = \{Drop: '#F43F5E', wDrop: '#E2A23B', alert: '#64748B'\}/);
});

// ── Step 2: skins behind an address key (?skin=a, ?skin=b, ?skin=c). Without the key nothing of them applies. ───────
const {SKINS, applySkin, skinOf} = await import('../src/lib/skin.js');
const skinCss = bare(read('../src/styles/skin.css'));
const skinRules = [...skinCss.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(m => [m[1].trim(), m[2].trim()]);
const declared = body => Object.fromEntries([...body.matchAll(/(--[a-z0-9-]+):\s*([^;]+);/g)].map(m => [m[1], m[2].trim()]));
const skinTokens = declared(skinRules.find(([sel]) => sel === ':root[data-skin]')[1]);

test('the key: only ?skin=a, ?skin=b and ?skin=c; it marks the document once and nothing is stored', () => {
  assert.deepEqual(SKINS, ['a', 'b', 'c']);
  assert.deepEqual(['?skin=a', '?range=7d&skin=b', '?skin=c', '?skin=d', '?skin=', '?skin=A', '', undefined].map(skinOf), ['a', 'b', 'c', undefined, undefined, undefined, undefined, undefined]);
  const root = {dataset: {}};
  assert.equal(applySkin('?skin=b', root), 'b');
  assert.deepEqual(root.dataset, {skin: 'b'});
  const plain = {dataset: {}};
  assert.equal(applySkin('?range=24h', plain), undefined);
  assert.deepEqual(plain.dataset, {}, 'no key, no mark: the usual colors');
  const main = read('../src/main.jsx');
  assert.match(main, /import '\.\/styles\/shell\.css';\nimport '\.\/styles\/skin\.css';\nimport '\.\/styles\/motion\.css';/);
  assert.ok(main.indexOf('applySkin(window.location.search, document.documentElement);') < main.indexOf('createRoot('), 'marked before the first paint');
  assert.ok(!/localStorage|sessionStorage|cookie/.test(read('../src/lib/skin.js').replace(/^\/\/.*$/gm, '')));
});

test('skin.css: every rule needs the mark, so a document without it is untouched; no blur, nothing moves, no new font', () => {
  assert.ok(skinRules.length >= 6);
  for (const [selector] of skinRules) for (const part of selector.split(/,(?![^()]*\))/)) assert.match(part.trim(), /^:root\[data-skin(="[abc]")?\]/, part);
  assert.ok(!/blur|backdrop-filter|filter\s*:/.test(skinCss), 'no blur and no filter');
  assert.ok(!/animation|transition|@keyframes/.test(skinCss), 'nothing moves');
  assert.ok(!/font-family|@font-face|@import|url\(/.test(skinCss), 'no new font and no file');
});

test('a skin changes the ground, the panels and the lines only: accent, numbers, meaning colors and chart series keep their values', () => {
  assert.deepEqual(skinTokens, {
    '--bg': '#000a14', '--panel-bg': 'rgb(12 26 48 / .72)', '--panel-border': 'rgb(148 170 220 / .22)', '--surface': '#0a1426',
    '--surface-raised': '#0f1b31', '--well': '#00060d', '--line': 'rgb(148 170 220 / .14)', '--track': '#13233f', '--text-3': '#8b9aab', '--skin-glow': 'rgb(17 41 119 / .55)',
  });
  const all = Object.assign({}, ...skinRules.map(([, body]) => declared(body)));
  for (const kept of ['--accent', '--btn-bg', '--num', '--danger', '--text-1', '--text-2', '--sep', '--font-body', '--font-mono']) assert.ok(!(kept in all), `${kept} is not a skin's to change`);
  assert.ok(!/#f43f5e|#e2a23b|#e07b39|#22d3ee/i.test(skinCss), 'no meaning color and no accent is written here');
  // b is a plus the corners, and nothing else
  assert.deepEqual(declared(skinRules.find(([sel]) => sel === ':root[data-skin="b"]')[1]), {'--radius': '6px', '--radius-panel': '12px'});
  assert.equal(skinRules.filter(([sel]) => /data-skin="a"/.test(sel)).length, 0, 'a has no rule of its own: it is what both share');
});

// WCAG contrast of text on the grounds a skin makes, the panel taken where the glow under it is strongest and where there is none
const channel = v => { const c = v / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
const luminance = ([r, g, b]) => 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
const hex = text => [1, 3, 5].map(i => parseInt(text.slice(i, i + 2), 16));
const rgba = text => { const m = /rgb\((\d+) (\d+) (\d+) \/ ([\d.]+)\)/.exec(text); return [[+m[1], +m[2], +m[3]], +m[4]]; };
const over = ([top, alpha], under) => top.map((v, i) => alpha * v + (1 - alpha) * under[i]);

test('contrast under a skin: Drop red, the warning and block oranges and every text color stay at 4.5:1 or more on each ground', () => {
  const ground = hex(skinTokens['--bg']);
  const glowRule = skinRules.find(([sel]) => sel === ':root[data-skin] body')[1];
  assert.match(glowRule, /^background: radial-gradient\(ellipse 85vw 75vh at 0 100%, var\(--skin-glow\), rgb\(17 41 119 \/ 0\)\) fixed, var\(--bg\);$/, 'one still gradient; it ends 25% short of the top');
  const brightest = over(rgba(skinTokens['--skin-glow']), ground);
  const grounds = {
    ground, 'panel, no glow under it': over(rgba(skinTokens['--panel-bg']), ground), 'panel, strongest glow under it': over(rgba(skinTokens['--panel-bg']), brightest),
    surface: hex(skinTokens['--surface']), 'raised surface': hex(skinTokens['--surface-raised']), well: hex(skinTokens['--well']),
  };
  const texts = {'--text-1': tokens['--text-1'], '--text-2': tokens['--text-2'], '--text-3': skinTokens['--text-3'], '--num': tokens['--num'], '--accent': tokens['--accent'],
    'Drop red': tokens['--danger'], 'warning orange': '#e2a23b', 'block orange': '#e07b39'};
  for (const [where, color] of Object.entries(grounds)) for (const [name, text] of Object.entries(texts)) {
    const ratio = contrast(hex(text), color);
    assert.ok(ratio >= 4.5, `${name} on ${where}: ${ratio.toFixed(2)}`);
  }
  assert.ok(contrast(hex(tokens['--danger']), grounds['panel, strongest glow under it']) >= 4.6, 'Drop red where the panel is brightest');
  assert.ok(contrast(hex(tokens['--text-3']), grounds['panel, no glow under it']) < 4.5, 'the usual small-text color would not do here, which is why a skin raises it');
});

test('outside the console a skin changes nothing: the intro, the login screen and the toasts over the intro get the usual values back', () => {
  const base = {'--bg': '#000000', '--panel-bg': '#03070bd9', '--surface': '#03070b', '--surface-raised': '#05090f', '--well': '#000', '--line': '#1e293b', '--track': '#0f172a', '--radius': '3px', '--radius-panel': '3px', '--radius-card': '3px'};
  const pin = skinRules.find(([sel]) => sel.includes('.intro'));
  assert.equal(pin[0], ':root[data-skin] .intro, :root[data-skin] .login, :root[data-skin] .alert-toasts.on-intro');
  assert.deepEqual(declared(pin[1]), base);
  for (const [name, value] of Object.entries(base)) if (!name.startsWith('--radius')) assert.equal(value, tokens[name], `${name} is the token's own value`);
  const rest = skinRules.find(([sel]) => sel === ':root[data-skin] .login, :root[data-skin] .alert-toasts.on-intro');
  assert.deepEqual(declared(rest[1]), {'--panel-border': tokens['--panel-border'], '--text-3': tokens['--text-3']}, 'the intro sets these two itself');
  assert.deepEqual(Object.keys({...declared(pin[1]), ...declared(rest[1])}).filter(n => !n.startsWith('--radius')).sort(), Object.keys(skinTokens).filter(n => n !== '--skin-glow').sort(), 'every token a skin changes is given back (the glow is the body\'s own, under the intro and the login screen)');
  assert.match(read('../src/components/AlertCenter.jsx'), /'alert-toasts' \+ \(pathname === '\/intro' \? ' on-intro' : ''\)/);
  assert.match(skinCss, /:root\[data-skin\] \.console \.recharts-cartesian-axis-tick-value \{ fill: var\(--text-3\); \}/);
  assert.match(skinCss, /:root\[data-skin\] \.console footer \{ color: var\(--text-3\); \}/);
});

// ── skin c: the boxes of the reference stills (2026-12-01) ─────────────────────────────────────────────────────────
test('skin c: a thin see-through fill, a faint light edge, large corners; the boxes inside a panel one step fainter; controls are not pills', () => {
  const c = declared(skinRules.find(([sel]) => sel === ':root[data-skin="c"]')[1]);
  assert.deepEqual(c, {'--panel-bg': 'rgb(12 26 94 / .34)', '--panel-border': 'rgb(160 185 255 / .14)', '--line': 'rgb(160 185 255 / .1)', '--card-bg': 'rgb(12 26 94 / .18)',
    '--radius': '6px', '--radius-panel': '15px', '--radius-card': '11px', '--skin-glow': 'rgb(17 41 119 / .46)'});
  assert.ok(rgba(c['--panel-bg'])[1] >= 0.3 && rgba(c['--panel-bg'])[1] <= 0.35, 'the fill is 30 to 35%');
  assert.ok(rgba(c['--card-bg'])[1] < rgba(c['--panel-bg'])[1], 'a box inside a panel is fainter than the panel');
  const cards = skinRules.find(([sel]) => sel.startsWith(':root[data-skin="c"] :is('));
  assert.equal(cards[0], ':root[data-skin="c"] :is(.inner-box, .quality, .modal .ticket-form, .kpi-tile)');
  assert.equal(cards[1], 'border-color: var(--panel-border); background: var(--card-bg);');
  // the corners: panels, the boxes inside them, controls. A badge is about 18px high, so 6px is not a pill.
  for (const [selector, token] of [['.panel', '--radius-panel'], ['.kpi', '--radius-panel'], ['.inner-box', '--radius-card'], ['.quality', '--radius-card'], ['.kpi-tile', '--radius-card'], ['.badge', '--radius'], ['input, select', '--radius']]) {
    assert.match(consoleCss, new RegExp(`(^|\\n)${selector.replace('.', '\\.')} \\{[^}]*border-radius: var\\(${token}\\)`), `${selector}: ${token}`);
  }
  assert.ok(!/box-shadow|blur|filter\s*:/.test(skinCss), 'no shadow and no blur');
});

test('skin c: Drop red stays at 4.5:1 or more where the glow is strongest, on a panel and on a box inside it; the glow was lowered for that, not the color', () => {
  const c = declared(skinRules.find(([sel]) => sel === ':root[data-skin="c"]')[1]);
  const ground = hex(skinTokens['--bg']), red = hex(tokens['--danger']);
  const at = glow => { const panel = over(rgba(c['--panel-bg']), over(rgba(glow), ground)); return [contrast(red, panel), contrast(red, over(rgba(c['--card-bg']), panel))]; };
  const [panel, card] = at(c['--skin-glow']);
  assert.ok(panel >= 4.5 && card >= 4.5, `panel ${panel.toFixed(2)}, box inside ${card.toFixed(2)}`);
  assert.ok(Math.abs(panel - 4.57) < 0.01 && Math.abs(card - 4.53) < 0.01, 'the reported values');
  assert.ok(at(skinTokens['--skin-glow'])[0] < 4.5, 'with the glow of a and b this fill would not do');
  assert.equal(tokens['--danger'], '#f43f5e');
  for (const [name, text] of Object.entries({'--text-1': tokens['--text-1'], '--text-2': tokens['--text-2'], '--text-3': skinTokens['--text-3'], '--num': tokens['--num'], '--accent': tokens['--accent'], warning: '#e2a23b', block: '#e07b39'})) {
    const card2 = over(rgba(c['--card-bg']), over(rgba(c['--panel-bg']), over(rgba(c['--skin-glow']), ground)));
    assert.ok(contrast(hex(text), card2) >= 4.5, name);
  }
});
