// Outside tools (2026-12-03): buttons that open Splunk, the two firewalls and the Falcon console in a new tab.
// The addresses are build-time settings; the tests hand in their own (names that are not real hosts). What is held
// here: no address in the code, no button without a usable address, every link a new tab without opener or referrer,
// and nothing but the event's index, source address and time in a Splunk search address.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync, readdirSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {EXTERNAL} from '../src/lib/externalConfig.js';
import {EXTERNAL_ENV, EXTERNAL_TOOLS, NEW_TAB_NOTE, SPLUNK_INDEXES, SPLUNK_WINDOW_SECONDS, baseUrl, copyText, externalConfig,
        falconDetectionsUrl, fw1RulesUrl, isIpv4, sidebarTools, splunkSearchUrl} from '../src/lib/externalTools.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const TOOLS = {splunk: 'http://splunk.example:8000', fw1: 'https://fw1.example', fw2: 'https://fw2.example', falcon: 'https://falcon.example'};
const NONE = {splunk: '', fw1: '', fw2: '', falcon: ''};
const SRC = '203.0.113.5';   // a documentation address
const AT = 1796180100;

// ── The settings ────────────────────────────────────────────────────────────────────────────────────────────────────
test('a setting is used only when it is an http or https address; anything else is no address', () => {
  assert.equal(baseUrl('https://tool.example'), 'https://tool.example');
  assert.equal(baseUrl('  http://tool.example:8000/  '), 'http://tool.example:8000');
  assert.equal(baseUrl('https://tool.example/base/'), 'https://tool.example/base', 'a path stays, without its last slash');
  assert.equal(baseUrl('HTTPS://Tool.Example'), 'https://tool.example');
  for (const bad of ['', '   ', undefined, null, 0, {}, 'tool.example', '//tool.example', '/console', 'ftp://tool.example', 'javascript:alert(1)',
    'data:text/html,x', 'file:///etc/hosts', 'https://', 'http://:8000', 'https://tool example']) {
    assert.equal(baseUrl(bad), '', String(bad));
  }
});

test('an address never carries an account, a query or a fragment from the setting', () => {
  assert.equal(baseUrl('https://name:word@tool.example'), '', 'an account in the setting hides the button');
  assert.equal(baseUrl('https://name@tool.example'), '');
  assert.equal(baseUrl('https://tool.example/?session=abc#frag'), 'https://tool.example');
  assert.equal(baseUrl('https://tool.example/start?key=abc'), 'https://tool.example/start');
});

test('the four settings: their names, and a tool for each one that is set', () => {
  assert.deepEqual(EXTERNAL_ENV, {splunk: 'VITE_EXT_SPLUNK_URL', fw1: 'VITE_EXT_FW1_URL', fw2: 'VITE_EXT_FW2_URL', falcon: 'VITE_EXT_FALCON_URL'});
  const env = {VITE_EXT_SPLUNK_URL: TOOLS.splunk + '/', VITE_EXT_FW1_URL: TOOLS.fw1, VITE_EXT_FW2_URL: 'fw2.example', VITE_EXT_FALCON_URL: ''};
  assert.deepEqual(externalConfig(env), {splunk: TOOLS.splunk, fw1: TOOLS.fw1, fw2: '', falcon: ''});
  assert.deepEqual(externalConfig({}), NONE);
  assert.deepEqual(externalConfig(undefined), NONE);
  assert.deepEqual(EXTERNAL, NONE, 'outside a build there is no setting: no button anywhere');
});

test('the sidebar group: the four names in order, only the tools that have an address', () => {
  assert.deepEqual(EXTERNAL_TOOLS.map(([, label]) => label), ['Splunk', '방화벽 FW1(외부)', '방화벽 FW2(내부)', 'Falcon 콘솔']);
  assert.deepEqual(sidebarTools(TOOLS).map(t => [t.label, t.href]),
    [['Splunk', TOOLS.splunk], ['방화벽 FW1(외부)', TOOLS.fw1], ['방화벽 FW2(내부)', TOOLS.fw2], ['Falcon 콘솔', TOOLS.falcon]]);
  assert.deepEqual(sidebarTools({...NONE, fw2: TOOLS.fw2}).map(t => t.key), ['fw2']);
  assert.deepEqual(sidebarTools(NONE), []);
  assert.deepEqual(sidebarTools(undefined), []);
});

// ── Splunk: one event's search ──────────────────────────────────────────────────────────────────────────────────────
test('Splunk search: the event\'s index and source as a quoted word, five minutes either side of its time', () => {
  assert.equal(SPLUNK_WINDOW_SECONDS, 300);
  assert.deepEqual(SPLUNK_INDEXES, ['fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web']);
  const url = splunkSearchUrl(TOOLS.splunk, {index: 'fiveeyes_ids', n_src: SRC, _time: AT});
  assert.equal(url, `http://splunk.example:8000/app/search/search?q=search%20index%3Dfiveeyes_ids%20%22203.0.113.5%22&earliest=${AT - 300}&latest=${AT + 300}`);
  const parsed = new URL(url);
  assert.deepEqual([...parsed.searchParams.keys()], ['q', 'earliest', 'latest']);
  assert.equal(parsed.searchParams.get('q'), 'search index=fiveeyes_ids "203.0.113.5"');
  // the time as the API sends it (text, with a fraction) gives whole seconds
  assert.match(splunkSearchUrl(TOOLS.splunk, {index: 'fiveeyes_web', n_src: SRC, _time: '1796180100.734'}), /index%3Dfiveeyes_web.*&earliest=1796179800&latest=1796180400$/);
  assert.match(splunkSearchUrl(TOOLS.splunk, {index: 'fiveeyes_fw', n_src: ` ${SRC} `, _time: AT}), /index%3Dfiveeyes_fw%20%22203\.0\.113\.5%22/);
});

test('Splunk search: no button for a source that is not an IPv4 address, an index outside the list, or no time', () => {
  const event = {index: 'fiveeyes_ids', n_src: SRC, _time: AT};
  for (const src of ['', '-', '?', 'unknown', '출발지 불명', undefined, null, '2001:db8::1', '::ffff:203.0.113.5', 'host.example', '203.0.113', '203.0.113.256', '203.0.113.5/32',
    '203.0.113.5 OR index=*', '203.0.113.5" | delete "', '0203.0.113.5']) {
    assert.equal(splunkSearchUrl(TOOLS.splunk, {...event, n_src: src}), '', String(src));
  }
  for (const index of ['', undefined, 'fiveeyes_mdr', 'fiveeyes_audit', '_internal', '*', 'fiveeyes_ids OR index=*', 'FIVEEYES_IDS']) {
    assert.equal(splunkSearchUrl(TOOLS.splunk, {...event, index}), '', String(index));
  }
  for (const time of ['', undefined, null, 'soon', NaN, 0, -5, Infinity]) assert.equal(splunkSearchUrl(TOOLS.splunk, {...event, _time: time}), '', String(time));
  assert.equal(splunkSearchUrl('', event), '', 'Splunk has no address');
  assert.equal(splunkSearchUrl(TOOLS.splunk, null), '');
  assert.ok(isIpv4('0.0.0.0') && isIpv4('255.255.255.255') && !isIpv4('256.1.1.1') && !isIpv4(203) && !isIpv4('1.2.3.4.5'));
});

test('Splunk search: nothing else of the event goes into the address', () => {
  const event = {index: 'fiveeyes_web', n_src: SRC, _time: AT, event_key: 'KEY-IN-EVENT', n_dst: '198.51.100.7', http_path: '/login.php', _raw: 'RAW-LINE', signature: 'SIG', sid: '1000101',
    hostname: 'HOST-NAME', detection_key: 'DETECTION-KEY', summary: 'SUMMARY'};
  const url = splunkSearchUrl(TOOLS.splunk, event);
  for (const word of ['KEY-IN-EVENT', '198.51.100.7', 'login', 'RAW-LINE', 'SIG', '1000101', 'HOST-NAME', 'DETECTION-KEY', 'SUMMARY']) assert.ok(!url.includes(word), word);
});

// ── The firewall and the Falcon console ─────────────────────────────────────────────────────────────────────────────
test('FW1 opens its rule screen and Falcon its detection list: one fixed screen each, no button without an address', () => {
  assert.equal(fw1RulesUrl(TOOLS.fw1), 'https://fw1.example/firewall_rules.php');
  assert.equal(falconDetectionsUrl(TOOLS.falcon), 'https://falcon.example/activity-v2/detections');
  assert.equal(fw1RulesUrl(''), '');
  assert.equal(falconDetectionsUrl(''), '');
  assert.equal(fw1RulesUrl.length, 1, 'the address takes nothing of a ticket');
  assert.equal(falconDetectionsUrl.length, 1, 'the address takes nothing of a detection');
});

// ── Copying a block target ──────────────────────────────────────────────────────────────────────────────────────────
test('copy: the Clipboard API where it works, the selection way where it does not, false when neither does', async () => {
  const written = [];
  assert.equal(await copyText(SRC, {navigator: {clipboard: {writeText: async text => { written.push(text); }}}}), true);
  assert.deepEqual(written, [SRC]);

  const made = [], calls = [];
  const area = () => { const a = {style: {}, setAttribute: (k, v) => { a[k] = v; }, select: () => calls.push('select')}; made.push(a); return a; };
  const page = worked => ({createElement: tag => { calls.push(tag); return area(); }, body: {appendChild: () => calls.push('in'), removeChild: () => calls.push('out')},
    execCommand: command => { calls.push(command); return worked; }});
  const refused = {clipboard: {writeText: async () => { throw new Error('not allowed'); }}};
  assert.equal(await copyText(SRC, {navigator: refused, document: page(true)}), true, 'the API refused: the old way');
  assert.deepEqual(calls, ['textarea', 'in', 'select', 'copy', 'out']);
  assert.equal(made[0].value, SRC);
  assert.equal(await copyText(SRC, {navigator: {}, document: page(false)}), false);
  assert.equal(await copyText(SRC, {navigator: {}}), false, 'no document to copy with');
  assert.equal(await copyText('', {navigator: {clipboard: {writeText: async () => { written.push('never'); }}}}), false, 'nothing to copy');
  assert.deepEqual(written, [SRC]);
});

// ── On the screens ──────────────────────────────────────────────────────────────────────────────────────────────────
let server, Sidebar, ExternalLink, DetailModal, ResponsePanel, DetailPanel, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
  ExternalLink = (await server.ssrLoadModule('/src/components/ExternalLink.jsx')).default;
  DetailModal = (await server.ssrLoadModule('/src/components/DetailModal.jsx')).default;
  ResponsePanel = (await server.ssrLoadModule('/src/components/ResponsePanel.jsx')).default;
  DetailPanel = (await server.ssrLoadModule('/src/pages/MdrDetectionsPage.jsx')).DetailPanel;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

const html = (component, props) => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}}, createElement(component, props)))
  .replace(/^(<link rel="preload"[^>]*\/>)+/, '');
const anchors = markup => [...markup.matchAll(/<a [^>]*>/g)].map(m => m[0]);
const outside = markup => anchors(markup).filter(a => a.includes('target="_blank"'));
const NEW_TAB = /target="_blank" rel="noopener noreferrer"/;

test('ExternalLink: no address, no button; with one a new tab without opener or referrer, and the words say so', () => {
  assert.equal(renderToStaticMarkup(createElement(ExternalLink, {href: ''}, '열기')), '');
  assert.equal(renderToStaticMarkup(createElement(ExternalLink, {}, '열기')), '');
  const link = renderToStaticMarkup(createElement(ExternalLink, {href: 'https://tool.example'}, '열기'));
  assert.match(link, /^<a class="ext-link" href="https:\/\/tool\.example" target="_blank" rel="noopener noreferrer" title="새 탭으로 열림">열기<svg/);
  assert.match(link, /<span class="sr-only"> \(새 탭으로 열림\)<\/span><\/a>$/);
  assert.equal(NEW_TAB_NOTE, '새 탭으로 열림');
});

test('Sidebar: without addresses it is the sidebar it was; with them a group of four links under the menu', () => {
  const side = props => html(Sidebar, {pathname: '/console', query: '', ...props});
  const plain = side({});
  assert.ok(!plain.includes('nav-external') && !plain.includes('바로가기') && !plain.includes('target="_blank"'));
  assert.equal(side({external: NONE}), plain);

  const full = side({external: TOOLS});
  assert.equal(full.replace(/<div class="nav-external".*?<\/div>/s, ''), plain, 'the menu itself is untouched');
  // 12/4: 고정 버튼이 로고 줄로 옮겨 가, 바로가기 묶음 뒤가 사이드바의 끝이다(SIEM 줄은 상태가 있을 때만).
  const group = /<\/nav><div class="nav-external" role="group" aria-label="바로가기">(.*?)<\/div><\/aside>/s.exec(full)[1];
  assert.match(group, /^<span class="nav-group-title" aria-hidden="true"><span class="nav-more">바로가기<\/span><\/span>/);
  const links = anchors(group);
  assert.deepEqual(links.map(a => /href="([^"]*)"/.exec(a)[1]), [TOOLS.splunk, TOOLS.fw1, TOOLS.fw2, TOOLS.falcon]);
  assert.deepEqual(links.map(a => /title="([^"]*)"/.exec(a)[1]),
    ['Splunk · 새 탭으로 열림', '방화벽 FW1(외부) · 새 탭으로 열림', '방화벽 FW2(내부) · 새 탭으로 열림', 'Falcon 콘솔 · 새 탭으로 열림'], 'the rail shows only icons: the name is the tooltip');
  for (const a of links) assert.match(a, /^<a class="nav-item nav-ext" href="[^"]*" target="_blank" rel="noopener noreferrer" title=/);
  assert.equal((group.match(/class="nav-label nav-more"/g) || []).length, 4, 'the names show when the sidebar is open');
  assert.equal((group.match(/nav-ext-mark/g) || []).length, 4, 'each link carries the new-tab arrow');
  assert.equal((group.match(/<span class="sr-only"> \(새 탭으로 열림\)<\/span>/g) || []).length, 4);
  assert.ok(!group.includes('aria-current') && !group.includes('menu-count'), 'not menu items: no selection, no count');

  const one = side({external: {...NONE, falcon: TOOLS.falcon}});
  assert.deepEqual(outside(one).map(a => /href="([^"]*)"/.exec(a)[1]), [TOOLS.falcon]);
});

test('Sidebar styles: the group hides what the rail has no room for, and the arrow sits at the icon\'s corner there', () => {
  const rules = read('../src/styles/shell.css').replace(/\/\*[\s\S]*?\*\//g, '');
  assert.match(rules, /\.nav-external \{ margin-top: 4px; overflow: hidden; \}/);
  assert.match(rules, /\.nav-item > svg\.nav-ext-mark \{ margin: 0 16px 0 6px; color: var\(--text-2\); \}/);
  assert.match(rules, /\.sidebar\[data-nav="rail"\] \.nav-item > svg\.nav-ext-mark \{ position: absolute; top: 5px; left: 33px; margin: 0; \}/);
  assert.match(read('../src/style.css'), /\.ext-link \{ display: inline-flex;[^}]*border: 1px solid var\(--sep\);[^}]*white-space: nowrap; \}/);
});

const IDS = {index: 'fiveeyes_ids', _time: AT, _raw: 'raw', engine: 'suricata', n_src: SRC, sid: '1000101', summary: 'SQLi', event_key: 'k'};
const modal = (detail, external) => html(DetailModal, {detail, onClose: () => {}, onSameSource: () => {}, onSameSid: () => {}, ...(external ? {external} : {})});

test('Event detail: [Splunk에서 열기] right after [같은 SID 보기], for this event only', () => {
  const plain = modal(IDS);
  assert.ok(!plain.includes('Splunk에서 열기') && !plain.includes('target="_blank"'), 'no address, no button');
  const shown = modal(IDS, TOOLS);
  assert.match(shown, /<button>같은 SID 보기<\/button><a class="ext-link" href="[^"]*" target="_blank" rel="noopener noreferrer" title="이 이벤트의 인덱스와 출발지로 앞뒤 5분을 검색 · 새 탭으로 열림">Splunk에서 열기<svg/);
  assert.deepEqual(outside(shown).map(a => /href="([^"]*)"/.exec(a)[1].replaceAll('&amp;', '&')), [splunkSearchUrl(TOOLS.splunk, IDS)]);
  assert.equal(shown.replace(/<a class="ext-link".*?<\/a>/s, ''), plain, 'nothing else in the window changes');
  // a firewall or web event has no SID button; the Splunk button stands where it would be
  const web = {...IDS, index: 'fiveeyes_web', engine: undefined, sid: undefined};
  assert.match(modal(web, TOOLS), /같은 출발지 이벤트 보기<\/button><a class="ext-link" href="http:\/\/splunk\.example:8000\/app\/search\/search\?q=search%20index%3Dfiveeyes_web%20/);
  for (const hidden of [{...IDS, n_src: '-'}, {...IDS, n_src: ''}, {...IDS, n_src: '2001:db8::1'}, {...IDS, index: 'fiveeyes_mdr'}, {...IDS, _time: ''}]) {
    assert.ok(!modal(hidden, TOOLS).includes('Splunk에서 열기'), JSON.stringify(hidden.n_src) + hidden.index);
  }
  assert.ok(!modal(IDS, {...TOOLS, splunk: ''}).includes('Splunk에서 열기'));
});

const TICKET = {id: 'FE-1', primary_src: SRC};
const REQUESTS = [
  {id: 1, target: SRC, status: 'requested', reason: 'why', requested_at: '2026-12-02T12:00:00+09:00'},
  {id: 2, target: '198.51.100.7', status: 'done', reason: 'why', requested_at: '2026-12-02T12:00:00+09:00', handled_at: '2026-12-02T12:10:00+09:00', handled_by: 'a'},
];
const response = (requests, external, requestBlock = '') => html(ResponsePanel, {requests, rules: {requestBlock}, ticket: TICKET, run: async () => true, auth: 'x', ...(external ? {external} : {})});
const FW1_LINK = '<a class="ext-link small" href="https://fw1.example/firewall_rules.php" target="_blank" rel="noopener noreferrer" title="새 탭으로 열림">FW1 규칙 화면 열기<svg';

test('Ticket response: beside each block target [IP 복사] and [FW1 규칙 화면 열기]', () => {
  const panel = response(REQUESTS, TOOLS);
  const heads = [...panel.matchAll(/<div class="request-head"><span class="mono">([^<]*)<\/span><span class="target-tools">(.*?)<\/span><span class="badge/gs)];
  assert.deepEqual(heads.map(h => h[1]), [SRC, '198.51.100.7'], 'the open request and the finished one');
  for (const [, , tools] of heads) {
    assert.ok(tools.startsWith('<button type="button" aria-live="polite">IP 복사</button>' + FW1_LINK), tools);
  }
  assert.equal(outside(panel).length, 2);
  for (const a of outside(panel)) assert.match(a, NEW_TAB);
  assert.ok(!/<div class="panel-head">.*?<\/h2><a /s.test(panel), 'the heading has no link while a target row has one');
  for (const word of ['FE-1', 'why']) assert.ok(!outside(panel).some(a => a.includes(word)), 'nothing of the ticket in the address');
});

test('Ticket response: without a block target only [FW1 규칙 화면 열기], in the heading', () => {
  const empty = response([], TOOLS);
  assert.ok(empty.includes('</h2>' + FW1_LINK), 'the heading carries the link');
  assert.ok(!empty.includes('IP 복사') && !empty.includes('target-tools'));
  assert.equal(outside(empty).length, 1);
  // the same where the form is not offered (a closed ticket and the like)
  const blocked = response([], TOOLS, '종결된 티켓입니다');
  assert.ok(blocked.includes('</h2>' + FW1_LINK) && !blocked.includes('IP 복사'));
});

test('Ticket response: FW1 without an address leaves the copy button only, and the panel as it was otherwise', () => {
  const before = response([]);
  assert.ok(!before.includes('target="_blank"') && !before.includes('FW1 규칙 화면 열기'));
  assert.equal(response([], NONE), before);
  assert.equal(response([], {...TOOLS, fw1: ''}), before, 'the other tools do not matter here');
  const rows = response(REQUESTS, NONE);
  assert.equal((rows.match(/<span class="target-tools"><button type="button" aria-live="polite">IP 복사<\/button><\/span>/g) || []).length, 2);
  assert.ok(!rows.includes('FW1 규칙 화면 열기') && !rows.includes('target="_blank"'));
});

const DETECTION = {detection_key: 'a'.repeat(64), _time: AT, hostname: 'HOST-NAME', severity_name: 'High', tactic: 'Execution', technique: 'User Execution', technique_id: 'T1204',
  detection_name: 'Name', blocked: 'false', status: 'new', product: 'epp', platform: 'Windows', file_sha256: 'b'.repeat(64), tickets: []};
const detail = external => html(DetailPanel, {row: DETECTION, auth: 'x', showToast: () => {}, search: '', onClose: () => {}, onBack: () => {}, ...(external ? {external} : {})});

test('MDR detail: [Falcon 콘솔 열기] opens the console\'s detection list, with nothing of this detection in the address', () => {
  assert.ok(!detail().includes('Falcon 콘솔 열기') && !detail().includes('target="_blank"'), 'no address, no button');
  const shown = detail(TOOLS);
  assert.match(shown, /<div class="form-actions mdr-detail-actions">.*?<a class="ext-link" href="https:\/\/falcon\.example\/activity-v2\/detections" target="_blank" rel="noopener noreferrer" title="새 탭으로 열림">Falcon 콘솔 열기<svg/s);
  const [link] = outside(shown);
  assert.equal(outside(shown).length, 1);
  for (const word of [DETECTION.detection_key, DETECTION.file_sha256, 'HOST-NAME', '?', '#']) assert.ok(!link.includes(word), word);
  assert.ok(!detail({...TOOLS, falcon: ''}).includes('Falcon 콘솔 열기'));
});

// ── The code and the repository ─────────────────────────────────────────────────────────────────────────────────────
const sources = (dir = new URL('../src/', import.meta.url)) => readdirSync(dir, {withFileTypes: true}).flatMap(entry => {
  const url = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir);
  return entry.isDirectory() ? sources(url) : /\.(js|jsx)$/.test(entry.name) ? [url] : [];
});

test('the code holds no outside address for these buttons: they come from the build\'s settings only', () => {
  for (const file of ['lib/externalTools.js', 'lib/externalConfig.js', 'components/ExternalLink.jsx', 'components/Sidebar.jsx', 'components/DetailModal.jsx',
    'components/ResponsePanel.jsx', 'pages/MdrDetectionsPage.jsx']) {
    const code = read('../src/' + file);
    assert.ok(!/https?:\/\/[A-Za-z0-9]/.test(code), file + ' writes an address');
    assert.ok(!/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(code), file + ' writes an IPv4 address');
  }
  assert.match(read('../src/lib/externalConfig.js'), /export const EXTERNAL = externalConfig\(import\.meta\.env \|\| \{\}\);/);
});

test('every link that opens a new tab, anywhere in the screens, gives the new page neither opener nor referrer', () => {
  let found = 0;
  for (const url of sources()) {
    for (const tag of readFileSync(url, 'utf8').match(/<a\b[^>]*target="_blank"[^>]*>/g) || []) {
      found += 1;
      assert.match(tag, /rel="noopener noreferrer"/, url.pathname);
    }
  }
  assert.ok(found >= 2, 'ExternalLink and the sidebar');
});

test('the repository holds an empty example of the settings; the file with the values stays out of Git', () => {
  const example = read('../external-tools.env.example');
  const lines = example.split('\n').filter(line => line && !line.startsWith('#'));
  assert.deepEqual(lines, Object.values(EXTERNAL_ENV).map(name => name + '='), 'the four names, each empty');
  assert.ok(example.includes('.env.production.local'), 'says where the values go');
  assert.ok(!/https?:\/\/[A-Za-z0-9]/.test(example), 'no address in the example');
  const ignored = read('../../.gitignore').split('\n');
  assert.ok(ignored.includes('.env.*'), '.env.production.local is ignored');
  assert.ok(!readdirSync(new URL('../', import.meta.url)).some(name => /^\.env(\.(?!production\.local$).*)?$/.test(name)),
    'no .env file that a test run or a dev server would read: only the build reads the settings');
});
