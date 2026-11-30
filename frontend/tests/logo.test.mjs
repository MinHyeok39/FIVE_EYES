// Team logo (console UI stage 1, 2026-11-30): the brand mark of the top bar, the login card and the browser tab icon
// show the team logo. The files are the original scaled down, nothing redrawn; the 1024px original is not in the source
// tree, so it can never reach a build.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync, readdirSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

const url = path => new URL(path, import.meta.url);
const read = path => readFileSync(url(path), 'utf8');

let server, TopBar, Login, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  TopBar = (await server.ssrLoadModule('/src/components/TopBar.jsx')).default;
  Login = (await server.ssrLoadModule('/src/components/Login.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

/** Width, height, bit depth and colour type from a PNG's first chunk, and the file's size. */
function pngHead(path) {
  const bytes = readFileSync(url(path));
  assert.equal(bytes.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', `${path}: PNG signature`);
  assert.equal(bytes.subarray(12, 16).toString('latin1'), 'IHDR', `${path}: first chunk`);
  return {width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20), depth: bytes[24], colorType: bytes[25], size: bytes.length};
}

/** Every file under src, as paths relative to it. */
function sourceFiles(dir = '../src/', prefix = '') {
  return readdirSync(url(dir), {withFileTypes: true}).flatMap(entry =>
    entry.isDirectory() ? sourceFiles(`${dir}${entry.name}/`, `${prefix}${entry.name}/`) : [prefix + entry.name]);
}

test('the logo files are the two scaled-down sizes, 8-bit RGBA; no other image, and no original, is in the source tree', () => {
  assert.deepEqual(readdirSync(url('../src/assets/')).sort(), ['fiveeyes-128.png', 'fiveeyes-64.png']);
  for (const size of [64, 128]) {
    const head = pngHead(`../src/assets/fiveeyes-${size}.png`);
    assert.deepEqual([head.width, head.height, head.depth, head.colorType], [size, size, 8, 6], `${size}px: 8-bit colour with alpha`);
    assert.ok(head.size < 16 * 1024, `${size}px stays small (${head.size} bytes)`);
  }
  const images = sourceFiles().filter(file => /\.(png|jpe?g|gif|webp|svg|ico)$/i.test(file));
  assert.deepEqual(images.sort(), ['assets/fiveeyes-128.png', 'assets/fiveeyes-64.png']);
});

test('the top bar shows the logo where the shield was, next to the name', () => {
  const bar = renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
    createElement(TopBar, {pathname: '/console', query: '', status: 'live', username: 'analyst', onLogout: () => {}})));
  const brand = /<div class="brand">(.*?)<\/div>/s.exec(bar)[1];
  // the name is the text next to it, so the image itself has no text; width and height hold its place while it loads
  assert.match(brand, /^<span class="brand-mark"><img src="[^"]*\/fiveeyes-64[^"/]*\.png" alt="" width="28" height="28"\/><\/span><b>FIVE_EYES<\/b>$/);
  assert.ok(!brand.includes('<svg'), 'no icon is drawn in its place');
});

test('the login card shows the logo above the name', () => {
  const card = renderToStaticMarkup(createElement(Login, {onSubmit: () => {}, error: ''}));
  assert.match(card, /<form><img class="login-logo" src="[^"]*\/fiveeyes-128[^"/]*\.png" alt="" width="48" height="48"\/><h1>FIVE_EYES<span>보안 관제 콘솔<\/span><\/h1>/);
  assert.equal(card.match(/<img /g).length, 1);
  assert.ok(!/<svg[^>]*lucide-shield/.test(card), 'the shield is gone from the card');
});

test('the browser tab icon is the 64px logo; the sizes on screen are fixed in the stylesheet', () => {
  assert.match(read('../index.html'), /<link rel="icon" type="image\/png" sizes="64x64" href="\/src\/assets\/fiveeyes-64\.png"\/>/);
  const css = read('../src/style.css');
  assert.match(css, /\.brand-mark \{ display: grid; place-items: center; width: 32px; height: 32px; \}/, 'the box keeps the 32px the old mark took');
  assert.match(css, /\.brand-mark img \{ display: block; width: 28px; height: 28px; \}/);
  assert.match(css, /\.login-logo \{ display: block; width: 48px; height: 48px; \}/);
});

test('the logo\'s red and orange stay inside the image: no stylesheet or script uses them', () => {
  const colours = /#e9002d|#ff7a01|rgba?\(\s*233[\s,]+0[\s,]+45|rgba?\(\s*255[\s,]+122[\s,]+1\b/i;
  const texts = sourceFiles().filter(file => /\.(css|js|jsx|json)$/.test(file));
  assert.ok(texts.length > 50, 'the source tree was read');
  for (const file of texts) assert.ok(!colours.test(read('../src/' + file)), `${file}: a logo colour outside the logo`);
  assert.ok(!colours.test(read('../index.html')), 'index.html');
});
