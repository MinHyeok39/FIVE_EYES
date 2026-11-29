// Console motion, step 2: the loading skeleton in Load (plan 2026-11-30, sections 4-2, 6-2; decisions D4, D5).
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const rules = read('../src/styles/motion.css').replace(/\/\*[\s\S]*?\*\//g, '');
const rule = selector => {
  const found = rules.split('}').map(r => r.split('{')).find(([s]) => s.trim() === selector);
  assert.ok(found, `rule ${selector}`);
  return found[1];
};
const px = (text, property) => new RegExp(`(?:^|[;\\s])${property}: ([^;]+);`).exec(text)[1].split(' ').map(v => parseFloat(v));

let server, Load;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ({Load} = await server.ssrLoadModule('/src/components/Panel.jsx'));
});
after(() => server.close());

const html = props => renderToStaticMarkup(createElement(Load, props, d => createElement('b', null, d.text)));
const BAR = '<span class="skeleton-bar" aria-hidden="true"></span>';

test('loading: the same words between still bars; failure and content are what they were', () => {
  assert.equal(html({state: {data: null, error: '', loading: true}}),
    `<div class="skeleton" role="status">${BAR}<p class="empty">조회 중…</p>${BAR}</div>`);
  assert.equal(html({state: {data: null, error: '시간 초과', loading: false}}), '<p class="load-error" role="alert">조회 실패: 시간 초과</p>');
  assert.equal(html({state: {data: {text: '12'}, error: '', loading: false}}), '<b>12</b>');
  // a refresh keeps the old data on screen (lib/useApi), so no skeleton and nothing to replay
  assert.equal(html({state: {data: {text: '12'}, error: '', loading: true}}), '<b>12</b>');
});

test('loading with a shape: room for the content, the words unchanged', () => {
  assert.equal(html({state: {data: null, error: ''}, shape: 'tickets'}),
    `<div class="skeleton skeleton-room skeleton-tickets" role="status">${BAR}${BAR}<p class="empty">조회 중…</p>${BAR}${BAR}</div>`);
  assert.equal(html({state: {data: null, error: 'x'}, shape: 'tickets'}), '<p class="load-error" role="alert">조회 실패: x</p>');
});

test('the plain skeleton is exactly as tall as the paragraph it replaces, margins included', () => {
  const common = read('../src/style.css');
  const [oldPadding] = /\.empty \{ padding: (\d+)px;/.exec(common).slice(1).map(Number);
  const oldFont = Number(/\.empty \{[^}]*font-size: (\d+)px;/.exec(common)[1]);   // the paragraph's default margin is 1em of this
  const block = rule('.skeleton'), words = rule('.skeleton > .empty'), bar = rule('.skeleton-bar');
  const [blockPad] = px(block, 'padding'), [wordsPad, wordsSide] = px(words, 'padding'), [barHeight] = px(bar, 'height');
  assert.equal(blockPad + barHeight + wordsPad, oldPadding, 'above the words');
  assert.equal(wordsSide, oldPadding, 'beside the words');
  assert.deepEqual(px(block, 'margin'), [oldFont, 0]);
  assert.deepEqual(px(words, 'margin'), [0]);
});

test('the bars are still and use what the design already has', () => {
  for (const selector of ['.skeleton', '.skeleton > .empty', '.skeleton-bar', '.skeleton-room']) assert.ok(!/animation|transition|transform|opacity/.test(rule(selector)), selector);
  const bar = rule('.skeleton-bar');
  assert.match(bar, /border-radius: var\(--radius\)/);
  assert.match(bar, /background: color-mix\(in srgb, var\(--sep\) \d+%, transparent\)/);
  assert.ok(!/#[0-9a-f]{3,8}\b|\brgba?\(|\bhsla?\(/i.test(rules.slice(rules.indexOf('.skeleton {'), rules.indexOf('@media (prefers-reduced-motion'))), 'no new color in the skeleton rules');
  assert.ok(!read('../src/style.css').includes('skeleton'), 'style.css is not touched');
});

test('only the Dashboard keeps room, and every shape it names has a height', () => {
  const pages = readdirSync(new URL('../src/pages/', import.meta.url)).filter(f => f.endsWith('.jsx'));
  const shapesIn = file => [...read(file).matchAll(/<Load [^>]*shape="([\w-]+)"/g)].map(m => m[1]);
  const used = shapesIn('../src/pages/OverviewPage.jsx');
  assert.deepEqual([...used].sort(), ['attackers', 'blocks', 'log', 'path', 'quality', 'tickets', 'trend', 'types', 'verdicts']);
  for (const page of pages.filter(f => f !== 'OverviewPage.jsx')) assert.deepEqual(shapesIn(`../src/pages/${page}`), [], page);
  const declared = [...rules.matchAll(/\.skeleton-([\w-]+) \{ --skeleton-room: (\d+)px; \}/g)].map(m => m[1]);
  assert.deepEqual([...new Set(declared)].sort(), [...used].sort());
  assert.match(rule('.skeleton-room'), /margin: 0; min-height: var\(--skeleton-room\);/);
  // KPI cards keep their place by themselves (a dash until the number arrives), so they take no skeleton
  const page = read('../src/pages/OverviewPage.jsx');
  const kpis = page.slice(page.indexOf('function Kpis('), page.indexOf('function Verdicts('));
  assert.ok(kpis.includes('<section className="kpis"') && !kpis.includes('<Load'), 'no Load inside Kpis');
});
