// 2026-12-03, the MDR list: 상세 brings the page to the detail panel and puts the focus on its title; the panel's
// 목록으로 brings it back to the row that was pressed. The row keeps its mark all the while.
// No browser here: the arithmetic is tested as it is, the DOM calls with stand-ins, the wiring in the source.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createElement, createRef} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {SCROLL_GAP, STICKY_BARS, scrollTarget, scrollToBox, stickyHeight} from '../src/lib/pageScroll.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

// ── Where the page goes ─────────────────────────────────────────────────────────────────────────────────────────────
test('a box is brought right under the bars that stick to the top, never above the page\'s start', () => {
  assert.equal(SCROLL_GAP, 12);
  assert.equal(scrollTarget(1000, 640, 148), 1000 + 640 - 148 - 12);
  assert.equal(scrollTarget(1000, -300, 148), 540, 'a box above the window: the page goes back up');
  assert.equal(scrollTarget(0, 100, 148), 0);
  assert.equal(scrollTarget(200.4, 99.7, 64, 0), 236, 'whole pixels');
});

const bar = (position, height) => ({position, getBoundingClientRect: () => ({height})});
const page = bars => ({querySelector: selector => bars[selector] || null});
const viewOf = (extra = {}) => ({getComputedStyle: el => ({position: el.position}), ...extra});

test('only a bar that sticks covers the top: the top bar always, the title row in a wide window', () => {
  assert.deepEqual(STICKY_BARS, ['.topbar', '.console-head']);
  assert.equal(stickyHeight(page({'.topbar': bar('sticky', 64), '.console-head': bar('sticky', 84)}), viewOf()), 148);
  assert.equal(stickyHeight(page({'.topbar': bar('sticky', 64), '.console-head': bar('static', 84)}), viewOf()), 64, 'narrow window: the title row scrolls away');
  assert.equal(stickyHeight(page({}), viewOf()), 0);
  // the two bars are the ones the stylesheets make sticky
  assert.match(read('../src/styles/shell.css'), /\.topbar \{ position: sticky; top: 0;/);
  assert.match(read('../src/style.css'), /\.console-head \{ position: sticky; top: 64px;/);
});

test('scrolling glides, or jumps for a reader who asked for less motion; without a window nothing happens', () => {
  const run = reduce => {
    const calls = [];
    const view = viewOf({scrollY: 500, scrollTo: to => calls.push(to), matchMedia: query => ({matches: reduce && query === '(prefers-reduced-motion: reduce)'})});
    const doc = {...page({'.topbar': bar('sticky', 64)}), defaultView: view};
    scrollToBox({ownerDocument: doc, getBoundingClientRect: () => ({top: 300})});
    return calls;
  };
  assert.deepEqual(run(false), [{top: 500 + 300 - 64 - 12, behavior: 'smooth'}]);
  assert.deepEqual(run(true), [{top: 724, behavior: 'auto'}]);
  assert.doesNotThrow(() => { scrollToBox(null); scrollToBox({ownerDocument: {defaultView: null}}); });
});

// ── The panel's title can take the focus ────────────────────────────────────────────────────────────────────────────
let server, Panel, DetailPanel, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Panel = (await server.ssrLoadModule('/src/components/Panel.jsx')).default;
  DetailPanel = (await server.ssrLoadModule('/src/pages/MdrDetectionsPage.jsx')).DetailPanel;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

test('Panel: a title is focusable by code only where a screen asks for it; every other panel is as it was', () => {
  assert.equal(renderToStaticMarkup(createElement(Panel, {title: '제목'}, 'x')), '<article class="panel "><div class="panel-head"><h2 class="panel-title">제목</h2></div>x</article>');
  assert.equal(renderToStaticMarkup(createElement(Panel, {title: '제목', titleRef: createRef()}, 'x')),
    '<article class="panel "><div class="panel-head"><h2 class="panel-title" tabindex="-1">제목</h2></div>x</article>');
});

const ROW = {detection_key: 'c'.repeat(64), _time: 1796180100, hostname: 'HOST', severity_name: 'Medium', tactic: 'Execution', detection_name: 'Name', blocked: 'false', tickets: []};
const detail = props => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
  createElement(DetailPanel, {row: ROW, auth: 'x', showToast: () => {}, search: '', onClose: () => {}, ...props})));

test('the detail panel: its title takes the focus, and 목록으로 stands before 닫기 in its heading', () => {
  const panel = detail({onBack: () => {}});
  assert.match(panel, /<h2 class="panel-title" tabindex="-1">탐지 상세<span class="sep">\|<\/span>/);
  assert.match(panel, /<\/h2><span class="mdr-detail-head-actions"><button type="button" class="link-btn">목록으로<\/button><button aria-label="닫기" class="icon-btn">/);
  assert.ok(!detail({}).includes('목록으로'), 'shown only where there is a list to go back to');
  assert.match(read('../src/styles/mdr.css'), /\.mdr-detail-head-actions \{ display: inline-flex; align-items: center; gap: 6px; \}/);
});

// ── The wiring ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('상세 marks the row and sends the page to the panel, every time it is pressed', () => {
  const code = read('../src/pages/MdrDetectionsPage.jsx');
  assert.match(code, /const openDetail = key => \{ setSelected\(key\); setJump\(n => n \+ 1\); \};/);
  assert.match(code, /<button className="link-btn" aria-expanded=\{r\.detection_key === selected\} onClick=\{\(\) => openDetail\(r\.detection_key\)\}>상세<\/button>/);
  assert.match(code, /\{sel && <DetailPanel row=\{sel\} auth=\{auth\} showToast=\{showToast\} search=\{search\} jump=\{jump\} onBack=\{backToRow\} onClose=\{\(\) => setSelected\(null\)\} \/>\}/);
  // in the panel: to the panel's box, then the focus on its title without a second jump of the page
  const effect = /const title = useRef\(null\);\n  useEffect\(\(\) => \{\n(.*?)\n  \}, \[key, jump\]\);/s.exec(code)[1];
  assert.match(effect, /scrollToBox\(heading\.closest\('\.panel'\) \|\| heading\);\n\s*heading\.focus\(\{preventScroll: true\}\);/);
  assert.match(code, /<Panel title="탐지 상세" subtitle="CrowdStrike Falcon · fiveeyes_mdr" titleRef=\{title\}/);
});

test('목록으로 goes back to the pressed row and its 상세 button; the row\'s mark and the panel stay', () => {
  const code = read('../src/pages/MdrDetectionsPage.jsx');
  const back = /const backToRow = \(\) => \{\n(.*?)\n  \};/s.exec(code)[1];
  assert.match(back, /const row = selectedRow\.current;/);
  assert.match(back, /scrollToBox\(row\);\n\s*row\.querySelector\('button'\)\?\.focus\(\{preventScroll: true\}\);/);
  assert.ok(!back.includes('setSelected'), 'the selection is not cleared: the mark stays');
  // the marked row is the one the ref holds, and the mark is the class it always was
  assert.match(code, /<tr key=\{r\.detection_key\} ref=\{r\.detection_key === selected \? selectedRow : undefined\} className=\{r\.detection_key === selected \? 'selected' : undefined\}>/);
  assert.match(read('../src/styles/mdr.css'), /\.mdr-detections-table tr\.selected \{ outline: 1px solid var\(--accent\); outline-offset: -1px; \}/);
  // 닫기 is still the only thing that clears the selection in the panel
  assert.equal((code.match(/setSelected\(null\)/g) || []).length, 1);
});
