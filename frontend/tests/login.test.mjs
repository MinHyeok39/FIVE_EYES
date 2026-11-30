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

test('the picture: the big logo is decoration, the words are the original artwork with their text as the image\'s name; no small logo, no numbers', () => {
  const markup = screen();
  assert.match(markup, /^<div class="login"><div class="login-form-col"><form>/);
  assert.equal(artOf(markup), '<span class="login-aperture" aria-hidden="true"></span>'
    + '<img class="login-wordmark" src="/src/assets/fiveeyes-wordmark.webp" alt="five eyes — 시선을 모아, 안심을 넓히다" width="681" height="286" loading="lazy"/>');
  assert.equal(markup.match(/<img/g).length, 1, 'the only image of the screen is the words');
  assert.ok(!/<svg|<canvas|recharts/.test(markup), 'no icon and no chart');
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

test('login.css: two columns; the logo 1.5 window heights, out past the top and the right, never under the form', () => {
  assert.match(rules, /\.login \{ --login-form-col: clamp\(420px, 38vw, 600px\); display: grid; grid-template-columns: var\(--login-form-col\) minmax\(0, 1fr\); min-height: 100vh; background: #000; \}/);
  assert.match(rules, /\.login-art \{ --login-aperture: min\(150vh, 1\.38 \* \(100vw - var\(--login-form-col\)\)\); position: relative; min-width: 0; overflow: hidden; isolation: isolate; background: #000; \}/);
  const logo = /\.login-aperture \{([^}]*)\}/.exec(rules)[1];
  assert.match(logo, /top: calc\(-0\.24 \* var\(--login-aperture\)\); right: calc\(-0\.247 \* var\(--login-aperture\)\); width: var\(--login-aperture\); height: var\(--login-aperture\);/);
  assert.match(logo, /background: url\('\.\.\/assets\/fiveeyes-1024\.webp'\) center \/ 100% 100% no-repeat;/, 'a background, so a hidden picture needs no file');
  // the hole (centre at 49.6% of the image, radius 18.7% of its side) is whole inside the window: 0.496 - 0.24 and 1 - 0.496 - 0.247 both exceed 0.187
  assert.ok(0.496 - 0.24 > 0.187 && 1 - 0.496 - 0.247 > 0.187);
  // the logo's outer edge (46.7% of the side from the centre) stays right of the form: (1 - 0.247 - 0.496 + 0.467) * 1.38 <= 1
  assert.ok((1 - 0.247 - 0.496 + 0.467) * 1.38 <= 1);
  assert.match(rules, /\.login form \{ width: min\(100%, 480px\); \}/);
  assert.match(rules, /\.login h1 \{[^}]*font-size: 36px;/);
});

test('login.css: brightness is plain opacity, 33% and 45% with the preview key; the words are laid over with screen; nothing is blurred or moves', () => {
  assert.deepEqual(APERTURE_LEVELS, {base: 33, preview: 45});
  assert.match(/\.login-aperture \{([^}]*)\}/.exec(rules)[1], /opacity: \.33;\s*$/);
  assert.match(rules, /\.login-art\[data-aperture="45"\] \.login-aperture \{ opacity: \.45; \}/);
  assert.match(/\.login-wordmark \{([^}]*)\}/.exec(rules)[1], /left: 56px; bottom: 56px; width: clamp\(260px, 30%, 400px\); height: auto; mix-blend-mode: screen;/);
  assert.ok(!/blur|backdrop-filter|filter\s*:/.test(rules), 'no blur and no filter');
  assert.ok(!/animation|transition|@keyframes/.test(rules), 'nothing moves');
  assert.equal(apertureLevel('?aperture=45'), '45');
  for (const off of ['', '?aperture=33', '?aperture=44', '?aperture=450', '?aperture=', '?transition=1']) assert.equal(apertureLevel(off), undefined, off);
  assert.ok(!screen().includes('data-aperture'), 'the base look carries no mark');
  assert.match(screen({search: '?aperture=45'}), /<div class="login-art" data-aperture="45">/);
});

test('a narrow window (1023px and under) shows the form only', () => {
  const narrow = /@media \(max-width: 1023px\) \{([\s\S]*?)\n\}/.exec(rules)[1];
  assert.match(narrow, /\.login \{ grid-template-columns: minmax\(0, 1fr\); \}/);
  assert.match(narrow, /\.login-art \{ display: none; \}/);
  assert.equal([...rules.matchAll(/@media \(max-width: (\d+)px\)/g)].map(m => Number(m[1])).sort().join(), '1023,1439');
});

test('the screen\'s rules live in login.css only, nothing comes from outside, and signing in is not touched', () => {
  assert.ok(!/\.login\b/.test(read('../src/style.css').replace(/\/\*[\s\S]*?\*\//g, '')), 'style.css has no login rule left');
  assert.match(read('../src/main.jsx'), /import '\.\/styles\/mdr\.css';\nimport '\.\/styles\/login\.css';\nimport '\.\/styles\/motion\.css';/);
  const component = read('../src/components/Login.jsx');
  for (const [name, text] of [['login.css', css], ['Login.jsx', component]]) assert.ok(!/https?:|\/\/[a-z0-9]/i.test(text.replace(/\/\/ .*$/gm, '')), `${name}: no outside address`);
  assert.deepEqual([...rules.matchAll(/url\(([^)]*)\)/g)].map(m => m[1]), ["'../assets/fiveeyes-1024.webp'"]);
  assert.ok(!/fetch\(|api\(|localStorage|sessionStorage|document\.cookie/.test(component), 'the screen only shows the form and hands the submit on');
  const app = read('../src/App.jsx');
  assert.match(app, /await api\('\/api\/health', credential\);\s*setUsername\(name\);\s*setAuth\(credential\);/, 'in only after the server has taken the credential');
  assert.match(app, /if \(!auth\) return <Login onSubmit=\{login\} error=\{loginError\} \/>;/);
});
