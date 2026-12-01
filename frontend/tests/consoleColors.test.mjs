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
