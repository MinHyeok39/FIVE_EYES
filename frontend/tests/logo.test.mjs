// Team logo (console UI stage 1, 2026-11-30): the brand mark of the top bar and the browser tab icon show the team
// logo, the original scaled down and nothing redrawn. The login screen has its own pictures since 2026-12-01
// (tests/login.test.mjs). No original artwork is in the source tree, so none can reach a build.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync, readdirSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

const url = path => new URL(path, import.meta.url);
const read = path => readFileSync(url(path), 'utf8');

let server, TopBar, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  TopBar = (await server.ssrLoadModule('/src/components/TopBar.jsx')).default;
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

test('the images of the source tree are the 64px logo and the two pictures of the login screen; no other image, no original', () => {
  assert.deepEqual(readdirSync(url('../src/assets/')).sort(), ['fiveeyes-1024.webp', 'fiveeyes-64.png', 'fiveeyes-wordmark.webp']);
  const head = pngHead('../src/assets/fiveeyes-64.png');
  assert.deepEqual([head.width, head.height, head.depth, head.colorType], [64, 64, 8, 6], '64px: 8-bit colour with alpha');
  assert.ok(head.size < 16 * 1024, `64px stays small (${head.size} bytes)`);
  const images = sourceFiles().filter(file => /\.(png|jpe?g|gif|webp|svg|ico)$/i.test(file));
  assert.deepEqual(images.sort(), ['assets/fiveeyes-1024.webp', 'assets/fiveeyes-64.png', 'assets/fiveeyes-wordmark.webp']);
});

test('the top bar shows the logo where the shield was, next to the name', () => {
  const bar = renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
    createElement(TopBar, {pathname: '/console', query: '', status: 'live', username: 'analyst', onLogout: () => {}})));
  const brand = /<div class="brand">(.*?)<\/div>/s.exec(bar)[1];
  // the name is the text next to it, so the image itself has no text; width and height hold its place while it loads
  assert.match(brand, /^<span class="brand-mark"><img src="[^"]*\/fiveeyes-64[^"/]*\.png" alt="" width="28" height="28"\/><\/span><b>FIVE_EYES<\/b>$/);
  assert.ok(!brand.includes('<svg'), 'no icon is drawn in its place');
});

test('the browser tab icon is the 64px logo; the size in the top bar is fixed in the stylesheet', () => {
  assert.match(read('../index.html'), /<link rel="icon" type="image\/png" sizes="64x64" href="\/src\/assets\/fiveeyes-64\.png"\/>/);
  const css = read('../src/style.css');
  assert.match(css, /\.brand-mark \{ display: grid; place-items: center; width: 32px; height: 32px; \}/, 'the box keeps the 32px the old mark took');
  assert.match(css, /\.brand-mark img \{ display: block; width: 28px; height: 28px; \}/);
});

test('the logo\'s red and orange stay inside the image: no stylesheet or script uses them', () => {
  const colours = /#e9002d|#ff7a01|rgba?\(\s*233[\s,]+0[\s,]+45|rgba?\(\s*255[\s,]+122[\s,]+1\b/i;
  const texts = sourceFiles().filter(file => /\.(css|js|jsx|json)$/.test(file));
  assert.ok(texts.length > 50, 'the source tree was read');
  for (const file of texts) assert.ok(!colours.test(read('../src/' + file)), `${file}: a logo colour outside the logo`);
  assert.ok(!colours.test(read('../index.html')), 'index.html');
});
