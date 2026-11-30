// Login screen (2026-12-01): two columns. Left, the form: a title, the two fields and one button. Right, the team logo
// as a large dark picture with the words "five eyes" and the slogan cut from the original artwork. A narrow window shows
// the form only. Signing in itself is what it was: App.jsx is not changed for this screen.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {APERTURE_LEVELS, apertureLevel} from '../src/lib/loginView.js';

const url = path => new URL(path, import.meta.url);
const read = path => readFileSync(url(path), 'utf8');
const css = read('../src/styles/login.css');
const rules = css.replace(/\/\*[\s\S]*?\*\//g, '');

let server, Login;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Login = (await server.ssrLoadModule('/src/components/Login.jsx')).default;
});
after(() => server.close());

const screen = (props = {}) => renderToStaticMarkup(createElement(Login, {onSubmit: () => {}, error: '', search: '', ...props}));
const formOf = markup => /<form>(.*?)<\/form>/s.exec(markup)[1];
const artOf = markup => /<div class="login-art"[^>]*>(.*?)<\/div><\/div>$/s.exec(markup)[1];

/** A lossless WebP's width, height and alpha flag (the VP8L chunk right after the RIFF header), with size and a short digest. */
function webpHead(path) {
  const bytes = readFileSync(url(path));
  assert.equal(bytes.subarray(0, 4).toString('latin1') + bytes.subarray(8, 16).toString('latin1'), 'RIFFWEBPVP8L', `${path}: a lossless WebP`);
  assert.equal(bytes[20], 0x2f, `${path}: VP8L signature`);
  const bits = bytes.readUInt32LE(21);
  return {width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1, alpha: (bits >>> 28) & 1, size: bytes.length,
          digest: createHash('sha256').update(bytes).digest('hex').slice(0, 16)};
}

test('the form: the title, the two fields and one button — nothing else', () => {
  const form = formOf(screen());
  // attributes are compared as sets: the order React writes them in is not part of the screen
  const attrs = tag => [...tag.matchAll(/ ([\w-]+)="([^"]*)"/g)].map(m => `${m[1]}=${m[2]}`).sort();
  const shape = form.replace(/<input[^>]*\/>/g, '<input/>');
  assert.equal(shape, '<h1>로그인</h1><label>아이디<input/></label><label>비밀번호<input/></label><button class="primary">로그인</button>');
  const [id, secret] = form.match(/<input[^>]*\/>/g);
  assert.deepEqual(attrs(id), ['autoComplete=username', 'name=username', 'required=', 'value=analyst']);
  assert.deepEqual(attrs(secret), ['autoComplete=current-password', 'name=password', 'required=', 'type=password']);
  assert.equal(form.match(/<button/g).length, 1, 'one button: no show-password, no sign-up, no outside sign-in');
  for (const tag of ['<a ', '<img', '<svg', '<small']) assert.ok(!form.includes(tag), `no ${tag} in the form`);
});

test('a failed sign-in is said in the form; without one the line is not there', () => {
  assert.ok(!screen().includes('role="alert"'));
  const form = formOf(screen({error: '인증에 실패했습니다'}));
  assert.match(form, /<\/label><p role="alert" class="error">인증에 실패했습니다<\/p><button class="primary">로그인<\/button>$/);
});

test('the picture: the big logo is decoration, the words are the original artwork with their text as its name; no small logo, no numbers', () => {
  const markup = screen();
  assert.match(markup, /^<div class="login"><div class="login-form-col"><form>/);
  assert.equal(artOf(markup), '<span class="login-aperture" aria-hidden="true"></span>'
    + '<span class="login-wordmark" role="img" aria-label="five eyes — 시선을 모아, 안심을 넓히다"></span>');
  // both pictures are backgrounds of login.css, so the markup holds no image element at all (and nothing to fetch when hidden)
  assert.ok(!/<img|<picture|<svg|<canvas|recharts/.test(markup), 'no image element, no icon and no chart');
  assert.equal(artOf(markup).replace(/<[^>]*>/g, ''), '', 'no text or number is written into the picture');
});

test('the two pictures are lossless copies of the artwork: the 1024px logo with transparency, and the words cut out at 681x286', () => {
  const logo = webpHead('../src/assets/fiveeyes-1024.webp'), words = webpHead('../src/assets/fiveeyes-wordmark.webp');
  assert.deepEqual([logo.width, logo.height, logo.alpha], [1024, 1024, 1]);
  assert.deepEqual([words.width, words.height, words.alpha], [681, 286, 0], 'on its black ground, as in the artwork');
  // made by ~/fe-notes/ref/logo/login_art.py, which re-opens each file and compares every pixel with the original
  assert.deepEqual([logo.digest, words.digest], ['28c1673a74e9a595', '7b9c5861aef24e57']);
  assert.ok(logo.size + words.size < 128 * 1024, `both stay small (${logo.size + words.size} bytes)`);
});

// The numbers of the logo artwork (measured on the 1024px original): the hole's centre, its radius and the outer radius, as shares of the image's side.
const HOLE_AT = 0.496, HOLE_R = 0.187, OUTER_R = 0.467;

test('login.css: two columns; the logo out past the top and the right with its hole whole, sized by three limits', () => {
  assert.match(rules, /\.login \{ --login-form-col: clamp\(420px, 38vw, 600px\); display: grid; grid-template-columns: var\(--login-form-col\) minmax\(0, 1fr\); min-height: 100vh; background: #000; \}/);
  const art = /\.login-art \{([^}]*)\}/.exec(rules)[1];
  assert.match(art, /--login-art-w: calc\(100vw - var\(--login-form-col\)\); --login-word-m: 40px; --login-word-w: clamp\(260px, 0\.3 \* var\(--login-art-w\), 400px\);/);
  assert.match(art, /--login-aperture: min\(150vh, 1\.38 \* var\(--login-art-w\), 0\.87 \* \(var\(--login-art-w\) \+ 100vh - 2 \* var\(--login-word-m\) - 1\.42 \* var\(--login-word-w\)\)\);/);
  assert.match(art, /position: relative; min-width: 0; overflow: hidden; isolation: isolate; background: #000;/);
  assert.match(rules, /@media \(min-width: 1440px\) \{ \.login-art \{ --login-word-m: 56px; \} \}/);
  const logo = /\.login-aperture \{([^}]*)\}/.exec(rules)[1];
  assert.match(logo, /top: calc\(-0\.24 \* var\(--login-aperture\)\); right: calc\(-0\.247 \* var\(--login-aperture\)\); width: var\(--login-aperture\); height: var\(--login-aperture\);/);
  assert.match(logo, /background: url\('\.\.\/assets\/fiveeyes-1024\.webp'\) center \/ 100% 100% no-repeat;/);
  const words = /\.login-wordmark \{([^}]*)\}/.exec(rules)[1];
  assert.match(words, /left: var\(--login-word-m\); bottom: var\(--login-word-m\); width: var\(--login-word-w\); aspect-ratio: 681 \/ 286; background: url\('\.\.\/assets\/fiveeyes-wordmark\.webp'\) center \/ 100% 100% no-repeat; mix-blend-mode: screen;/);
  assert.ok(Math.abs(1.42 - (1 + 286 / 681)) < 0.001, '1.42 is the words\' width plus height, in widths');
  // the hole is whole inside the window at any size: its centre is further from the top and from the right than its radius
  assert.ok(HOLE_AT - 0.24 > HOLE_R && 1 - HOLE_AT - 0.247 > HOLE_R);
  // the logo's outer edge stays right of the form at any size: (1 - 0.247 - 0.496 + 0.467) * 1.38 <= 1
  assert.ok((1 - 0.247 - HOLE_AT + OUTER_R) * 1.38 <= 1);
  assert.match(rules, /\.login form \{ width: min\(100%, 480px\); \}/);
  assert.match(rules, /\.login h1 \{[^}]*font-size: 36px;/);
});

// The layout of login.css in numbers, for a window of W x H CSS pixels (no scrollbar on this screen).
function layout(W, H) {
  const clamp = (lo, v, hi) => Math.max(lo, Math.min(v, hi));
  const form = clamp(420, 0.38 * W, 600), art = W - form, margin = W >= 1440 ? 56 : 40;
  const wordW = clamp(260, 0.3 * art, 400), wordH = wordW * 286 / 681;
  const side = Math.min(1.5 * H, 1.38 * art, 0.87 * (art + H - 2 * margin - 1.42 * wordW));
  const cx = W + 0.247 * side - side + HOLE_AT * side, cy = -0.24 * side + HOLE_AT * side;
  const formRight = form / 2 + Math.min(form - 96, 480) / 2;
  return {side, form, art, cx, cy, hole: HOLE_R * side, outer: OUTER_R * side,
          words: {left: form + margin, right: form + margin + wordW, top: H - margin - wordH, bottom: H - margin}, gap: form + margin - formRight};
}

test('the words stay off the logo, the hole stays whole and the form keeps its distance at the check windows and in between', () => {
  // second screen check (2026-12-01): at 1440 and 1280 wide about 30% of the words' pixels sat on a blade.
  // ~/fe-notes/ref/logo/login_overlap.py counts those pixels from the two images: 0.0% at each of these windows, and at most
  // 0.24% (a very tall 2432x1600 window) anywhere between 1024x480 and 2560x1600.
  const windows = [[1024, 665], [1280, 665], [1366, 657], [1440, 780], [1680, 900], [1920, 945], [2560, 1185]];
  const check = ([W, H]) => {
    const l = layout(W, H), name = `${W}x${H}`;
    // the words' box: its corner nearest the logo's centre is the upper right one
    const corner = Math.hypot(l.words.right - l.cx, l.words.top - l.cy) - l.outer;
    assert.ok(corner >= -42, `${name}: the box corner is ${corner.toFixed(0)}px from the outer edge (the words' ink starts further in)`);
    for (const [x, y] of [[l.words.left, l.words.top], [l.words.left, l.words.bottom], [l.words.right, l.words.bottom]]) {
      assert.ok(Math.hypot(x - l.cx, y - l.cy) > l.outer, `${name}: the other three corners are on black`);
    }
    assert.ok(l.cy - l.hole > 0 && W - l.cx - l.hole > 0 && l.cx - l.hole > l.form && H - l.cy - l.hole > 0, `${name}: the hole is whole`);
    assert.ok(l.cx - l.outer >= l.form, `${name}: the logo does not reach under the form`);
    assert.ok(l.gap >= 64, `${name}: ${l.gap.toFixed(0)}px between the form and the words`);
    return l;
  };
  const sides = windows.map(w => Math.round(check(w).side));
  assert.deepEqual(sides, [713, 878, 918, 1027, 1225, 1384, 1778], 'the logo\'s side at each check window');
  for (let W = 1024; W <= 2560; W += 64) for (let H = 480; H <= 1600; H += 40) check([W, H]);
});

test('login.css: brightness is plain opacity, 45% and the first version\'s 33% with the preview key; the words are laid over with screen; nothing is blurred or moves', () => {
  assert.deepEqual(APERTURE_LEVELS, {base: 45, preview: 33});
  assert.match(/\.login-aperture \{([^}]*)\}/.exec(rules)[1], /opacity: \.45;\s*$/);
  assert.match(rules, /\.login-art\[data-aperture="33"\] \.login-aperture \{ opacity: \.33; \}/);
  assert.ok(!/blur|backdrop-filter|filter\s*:/.test(rules), 'no blur and no filter');
  assert.ok(!/animation|transition|@keyframes/.test(rules), 'nothing moves');
  assert.equal(apertureLevel('?aperture=33'), '33');
  for (const off of ['', '?aperture=45', '?aperture=34', '?aperture=330', '?aperture=', '?transition=1']) assert.equal(apertureLevel(off), undefined, off);
  assert.ok(!screen().includes('data-aperture'), 'the base look carries no mark');
  assert.match(screen({search: '?aperture=33'}), /<div class="login-art" data-aperture="33">/);
});

test('a narrow window (1023px and under) shows the form only, and neither picture is asked for', () => {
  const narrow = /@media \(max-width: 1023px\) \{([\s\S]*?)\n\}/.exec(rules)[1];
  assert.match(narrow, /\.login \{ grid-template-columns: minmax\(0, 1fr\); \}/);
  assert.match(narrow, /\.login-art \{ display: none; \}/);
  assert.deepEqual([...rules.matchAll(/@media \(([a-z-]+): (\d+)px\)/g)].map(m => `${m[1]} ${m[2]}`), ['min-width 1440', 'max-width 1023']);
  // both files are backgrounds of elements inside .login-art: nothing in the markup or in Login.jsx names a picture file
  assert.deepEqual([...rules.matchAll(/([.\w-]+) \{[^}]*url\(([^)]*)\)/g)].map(m => `${m[1]} ${m[2]}`),
    [".login-aperture '../assets/fiveeyes-1024.webp'", ".login-wordmark '../assets/fiveeyes-wordmark.webp'"]);
  assert.ok(!/\.webp|\.png|<img|import .* from '\.\.\/assets/.test(read('../src/components/Login.jsx')));
});

test('the screen\'s rules live in login.css only, nothing comes from outside, and signing in is not touched', () => {
  assert.ok(!/\.login\b/.test(read('../src/style.css').replace(/\/\*[\s\S]*?\*\//g, '')), 'style.css has no login rule left');
  assert.match(read('../src/main.jsx'), /import '\.\/styles\/mdr\.css';\nimport '\.\/styles\/login\.css';\n/);
  const component = read('../src/components/Login.jsx');
  for (const [name, text] of [['login.css', css], ['Login.jsx', component]]) assert.ok(!/https?:|\/\/[a-z0-9]/i.test(text.replace(/\/\/ .*$/gm, '')), `${name}: no outside address`);
  assert.ok(!/fetch\(|api\(|localStorage|sessionStorage|document\.cookie/.test(component), 'the screen only shows the form and hands the submit on');
  const app = read('../src/App.jsx');
  assert.match(app, /await api\('\/api\/health', credential\);\s*setUsername\(name\);\s*setAuth\(credential\);/, 'in only after the server has taken the credential');
  assert.match(app, /if \(!auth\) return <Login onSubmit=\{login\} error=\{loginError\} \/>;/);
});
