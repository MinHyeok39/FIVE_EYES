// P7-1 stage 4: real-time alerts in the browser. The rules for merging, toasts, unread counts and links, and that an attack
// string in an alert is shown as text only (rendered here with React, inside this test only).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {alertBody} from '../src/lib/alertBody.js';
import {EMPTY, INTRO_WINDOW_SECONDS, KEEP, MAX_TOASTS, alertDetail, alertHref, alertTime, clip, introSeesList, listItems, mergeAlerts, oneLine, recentItems,
        statusLine, toastGroups, unreadCount, visibleToasts} from '../src/lib/alerts.js';

const T = 1794452460; // 2026-11-12 12:01:00 KST
let next = 0;
const alert = (over = {}) => {
  next += 1;
  return {id: 'a' + String(next).padStart(15, '0'), seq: next, created_seq: next, round: 1, toast: true, time: T + 50, first_seen: T + 1, last_seen: T + 50,
          count: 3, engine: 'suricata', engine_label: 'Suricata 내부 IPS', sid_label: '1000101', gid: '1', sid: '1000101', signature: 'CUSTOM WEB SQLi',
          threat_type: 'SQL Injection', severity: 'Critical', priority: '1', src: '10.10.10.101', src_port: '40000', many_ports: false, src_label: 'Artex',
          dest_ip: '192.168.20.10', dest_port: '80', dest_label: 'Victim', actions: [{id: 'wDrop', label: '차단 룰(미차단)', count: 3}], fp: false,
          request: 'suricata[1]: [1:1000101:5] CUSTOM WEB SQLi', request_cut: false, ...over};
};
const answer = (alerts, extra = {}) => ({mode: 'LIVE', seq: Math.max(0, ...alerts.map(a => a.seq)), alerts, status: {state: 'ok', delay_note: '30초마다 확인 · 최대 약 1분 지연', gaps: []}, ...extra});

test('the first answer fills the list without toasts; later new alerts raise them, updates and quiet ones do not', () => {
  const first = alert(), quiet = alert({toast: false});
  let {state, fresh} = mergeAlerts(EMPTY, answer([first]));
  assert.equal(fresh.length, 0, 'what was there before the page opened is not news');
  const updated = {...first, seq: 10, count: 7};
  ({state, fresh} = mergeAlerts(state, answer([updated, quiet, alert({seq: 11})], {seq: 11})));
  assert.deepEqual(fresh.map(a => a.seq), [11], 'an update (x N grew) and a catch-up alert stay in the list only');
  assert.equal(state.alerts.find(a => a.id === first.id).count, 7);
  assert.equal(state.seq, 11);
});

test('only the 200 most recently updated alerts are kept', () => {
  const many = Array.from({length: KEEP + 30}, () => alert());
  const {state} = mergeAlerts(EMPTY, answer(many));
  assert.equal(state.alerts.length, 200);
  assert.equal(Math.min(...state.alerts.map(a => a.seq)), many[30].seq);
});

test('a backend restart (seq went back) empties the list and asks again from 0, without toasts', () => {
  let {state} = mergeAlerts(EMPTY, answer([alert({seq: 500, created_seq: 500})], {seq: 500}));
  ({state} = mergeAlerts(state, answer([], {seq: 3})));
  assert.deepEqual([state.seq, state.alerts.length, state.loaded], [0, 0, false]);
  const again = mergeAlerts(state, answer([alert({seq: 2, created_seq: 2})], {seq: 3}));
  assert.equal(again.fresh.length, 0);
});

test('one toast per poll round and source, the most severe alert first', () => {
  const groups = toastGroups([
    alert({round: 4, severity: 'High', count: 9}), alert({round: 4, severity: 'Critical', count: 1}),
    alert({round: 4, src: '10.10.10.100', src_label: 'Kali', severity: 'High'}), alert({round: 5, severity: 'High'}),
  ]);
  assert.equal(groups.length, 3);
  assert.deepEqual(groups.map(g => [g.round, g.src, g.alerts.length, g.critical]), [[4, '10.10.10.101', 2, true], [4, '10.10.10.100', 1, false], [5, '10.10.10.101', 1, false]]);
  assert.equal(groups[0].alerts[0].severity, 'Critical');
  assert.equal(groups[0].events, 10);
});

test(`at most ${MAX_TOASTS} toasts on screen, the rest folded into one line`, () => {
  const toasts = Array.from({length: 7}, (_, i) => ({key: 'k' + i}));
  const {shown, hidden} = visibleToasts(toasts);
  assert.ok(MAX_TOASTS >= 3 && MAX_TOASTS <= 5);
  assert.deepEqual(shown.map(t => t.key), ['k6', 'k5', 'k4', 'k3']);
  assert.equal(hidden, 3);
  assert.deepEqual(visibleToasts([{key: 'x'}]), {shown: [{key: 'x'}], hidden: 0, waiting: 0});
});

test('unread counts alerts created after the last read, not updates', () => {
  const list = [alert({created_seq: 3, seq: 9}), alert({created_seq: 8, seq: 8})];
  assert.equal(unreadCount(list, 0), 2);
  assert.equal(unreadCount(list, 5), 1);
  assert.equal(unreadCount(list, 8), 0);
});

test('the list has the newest event first and the pause and failure lines in time order', () => {
  const state = {...EMPTY, alerts: [alert({time: T}), alert({time: T + 300})], gaps: [{seq: 5, kind: 'idle', start: T - 900, end: T + 100, text: '경보 조회 쉼 11:46~12:02'}]};
  const items = listItems(state);
  assert.deepEqual(items.map(i => (i.gap ? i.text : i.time)), [T + 300, '경보 조회 쉼 11:46~12:02', T]);
});

test('status line: delay note, failure from the backend or the browser, demo, cut', () => {
  assert.equal(statusLine(EMPTY).text, '경보 조회 준비 중');
  assert.equal(statusLine(mergeAlerts(EMPTY, answer([])).state).text, '30초마다 확인 · 최대 약 1분 지연');
  assert.deepEqual(statusLine({...EMPTY, status: {state: 'failed', text: '경보 조회 실패 (timeout)'}}), {tone: 'failed', text: '경보 조회 실패 (timeout)'});
  assert.deepEqual(statusLine({...EMPTY, error: 'Failed to fetch'}), {tone: 'failed', text: '경보 조회 실패 (Failed to fetch)'});
  assert.equal(statusLine({...EMPTY, status: {state: 'demo', text: 'DEMO 모드: 경보 없음'}}).tone, 'demo');
  assert.equal(statusLine({...EMPTY, status: {state: 'ok', truncated: true, text: '경보 과다, 앞부분 생략'}}).tone, 'warn');
});

test('time in KST seconds, first to last when grouped; the presenting line', () => {
  assert.equal(alertTime(alert()), '12:01:01~12:01:50');
  assert.equal(alertTime(alert({count: 1, first_seen: T + 50})), '12:01:50');
  const state = {...EMPTY, alerts: [alert()]};
  assert.equal(oneLine(state), '실제 경보 · 12:01:01~12:01:50 (1000101) CUSTOM WEB SQLi ×3 · 10.10.10.101:40000 → 192.168.20.10:80');
  assert.equal(oneLine({...EMPTY, status: {state: 'failed', text: '경보 조회 실패 (x)'}}), '경보 조회 실패 (x)');
});

test('the link opens the console event list for the same source, SID and minutes, with the alert detail', () => {
  const a = alert({gid: '1', sid: '1000101'});
  const url = new URL(alertHref(a), 'http://x');
  assert.equal(url.pathname, '/console/events');
  assert.deepEqual(Object.fromEntries(url.searchParams), {alert_from: String(T + 1), alert_to: String(T + 51), alert_src: '10.10.10.101', source: 'fiveeyes_ids', q: '[1:1000101:', alert: a.id});
});

test('an attack string in the request line is rendered as text, never as markup', () => {
  const attack = '<script>alert(document.cookie)</script><img src=x onerror=alert(1)>';
  const html = renderToStaticMarkup(alertBody(alert({request: attack, signature: '<b>XSS</b>'})));
  assert.ok(!html.includes('<script>') && !html.includes('<img') && !html.includes('<b>XSS'));
  assert.ok(html.includes('&lt;script&gt;alert(document.cookie)&lt;/script&gt;') && html.includes('&lt;b&gt;XSS&lt;/b&gt;'));
  assert.ok(html.includes('실제 경보') && !/\bLAB\b/.test(html), 'marked as real, without "LAB" (11-06 rule)');
  const source = readFileSync(new URL('../src/lib/alertBody.js', import.meta.url), 'utf8') + readFileSync(new URL('../src/components/AlertCenter.jsx', import.meta.url), 'utf8');
  assert.ok(!source.includes('dangerouslySetInnerHTML') && !source.includes('innerHTML') && !/href=\{[^}]*request/.test(source));
});

test('the request text is cut at 200 characters; a missing one says so', () => {
  assert.equal(clip('x'.repeat(250)).length, 201);
  assert.equal(clip('short'), 'short');
  const html = renderToStaticMarkup(alertBody(alert({request: null})));
  assert.ok(html.includes('원문 없음'));
  assert.ok(renderToStaticMarkup(alertBody(alert({fp: true}))).includes('오탐 의심'));
});

test('alerts never feed the attack map', () => {
  for (const file of ['../src/lib/alerts.js', '../src/lib/alertBody.js', '../src/components/AlertCenter.jsx']) {
    const text = readFileSync(new URL(file, import.meta.url), 'utf8');
    assert.ok(!/attackSim|attackFlow|AttackMap|mapStage/.test(text), file);
  }
});

// 13:1x check: opening an alert's event turned the whole app black. DetailModal calls isCross?.(row), and the alert path
// passed false. The real modal is rendered here with the props the alert path builds.
let server, DetailModal, AlertCenterModule;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  DetailModal = (await server.ssrLoadModule('/src/components/DetailModal.jsx')).default;
  AlertCenterModule = await server.ssrLoadModule('/src/components/AlertCenter.jsx');
});
after(() => server.close());

// The shape /api/alerts/{id}/event answers (analytics.decorate + event_key), for the alert of the check.
const EVENT_ROW = {index: 'fiveeyes_ids', _time: '1794456718', _raw: '<script>x</script> suricata[1]: [1:2049400:1] ET SCAN [Priority: 2] {TCP} 10.10.10.100:4000 -> 192.168.20.10:80',
  engine: 'suricata', gid: '1', sid: '2049400', signature: 'ET SCAN', n_src: '10.10.10.100', n_dst: '192.168.20.10', n_sport: '4000', n_dport: '80',
  n_action: 'alert', action_label: '경보', src_label: 'Kali', layer: 'Suricata 내부 IPS', summary: 'Suricata 내부 IPS 경보 · ET SCAN · Kali 10.10.10.100 → Victim:80',
  threat_type: 'Scan / Recon', severity: 'High', event_key: 'v1.fiveeyes_ids.1794456718.' + 'a'.repeat(64)};

test('an alert opens the event detail without breaking the page (13:1x black screen)', () => {
  const props = {...alertDetail(EVENT_ROW), onClose: () => {}, onSameSource: () => {}, onSameSid: () => {}};
  assert.equal(props.isCross, undefined, 'no flag where the modal expects a function');
  const html = renderToStaticMarkup(createElement(DetailModal, {detail: props.row, isCross: props.isCross, evidence: props.evidence, onClose: props.onClose, onSameSource: props.onSameSource, onSameSid: props.onSameSid}));
  assert.ok(html.includes('이벤트 상세') && html.includes('같은 SID 보기') && html.includes('티켓 생성'));
  assert.ok(html.includes('&lt;script&gt;x&lt;/script&gt;') && !html.includes('<script>x'));
  // What the alert path used to pass: the same render throws the error of the check.
  assert.throws(() => renderToStaticMarkup(createElement(DetailModal, {detail: EVENT_ROW, isCross: false, evidence: false, onClose: () => {}})), /is not a function/);
});

test('presenting hides the toasts without closing them; they come back with the panels', () => {
  const toasts = Array.from({length: 6}, (_, i) => ({key: 'k' + i}));
  assert.deepEqual(visibleToasts(toasts, true), {shown: [], hidden: 0, waiting: 6});
  assert.equal(visibleToasts(toasts, false).shown.length, MAX_TOASTS);
});

test('unread: counted while nobody looks, back to 0 when the list is seen', () => {
  // What AlertCenter keeps: readSeq moves to the current seq when the intro list is open on a visible page or the bell opens.
  let readSeq = 0;
  const step = (alerts, seq, look) => { if (look) readSeq = seq; return unreadCount(alerts, readSeq); };
  const a1 = alert({created_seq: 1, seq: 1}), a2 = alert({created_seq: 2, seq: 2}), a3 = alert({created_seq: 3, seq: 3});
  assert.equal(step([a1], 1, introSeesList({open: true, pageHidden: false})), 0, 'open intro list: seen');
  assert.equal(step([a1, a2], 2, introSeesList({open: false, pageHidden: false})), 1, 'folded: the tab badge shows 1');
  assert.equal(step([a1, {...a2, seq: 4, count: 9}, a3], 4, introSeesList({open: false, pageHidden: false})), 2, 'an update (x N) is not a new one');
  assert.equal(step([a1, a2, a3], 4, introSeesList({open: true, pageHidden: true})), 2, 'a hidden page does not count as seen');
  assert.equal(step([a1, a2, a3], 4, true), 0, 'bell opened or the panel unfolded');
});

test('the intro page itself takes only the alert actions, so a poll redraws the alert list, not the charts and the map', () => {
  const page = readFileSync(new URL('../src/pages/IntroPage.jsx', import.meta.url), 'utf8');
  const body = page.slice(page.indexOf('export default function IntroPage'));
  assert.ok(body.includes('useAlertControl()') && !body.includes('useAlerts()'));
});

// Second check (13:4x): an error in an alert part shows one line instead of a black app, and the bell menu closes on a pick.
test('an alert part that fails shows one line, "경보 표시 오류", with a close button where it can be closed', () => {
  const {AlertBoundary, ALERT_ERROR} = AlertCenterModule;
  assert.equal(ALERT_ERROR, '경보 표시 오류');
  assert.deepEqual(AlertBoundary.getDerivedStateFromError(new TypeError('o is not a function')), {failed: true});
  const closed = [];
  const boundary = new AlertBoundary({children: createElement('span', null, 'list'), className: 'alert-error-modal', onClose: () => closed.push(1)});
  assert.equal(renderToStaticMarkup(boundary.render()), '<span>list</span>', 'nothing changes while it works');
  boundary.state = AlertBoundary.getDerivedStateFromError();
  const fallback = boundary.render();
  assert.equal(renderToStaticMarkup(fallback), '<p class="alert-error alert-error-modal" role="alert">경보 표시 오류<button type="button">닫기</button></p>');
  fallback.props.children[1].props.onClick();
  assert.deepEqual(closed, [1]);
  const plain = new AlertBoundary({children: null});
  plain.state = {failed: true};
  assert.equal(renderToStaticMarkup(plain.render()), '<p class="alert-error" role="alert">경보 표시 오류</p>');
});

test('the four alert places sit inside that boundary: event detail, toasts, bell menu, intro list', () => {
  const read = file => readFileSync(new URL(file, import.meta.url), 'utf8');
  const layout = read('../src/components/ConsoleLayout.jsx'), center = read('../src/components/AlertCenter.jsx'), intro = read('../src/pages/IntroPage.jsx');
  assert.match(layout, /<AlertBoundary key=\{[^}]+\} className="alert-error-modal" onClose=\{closeDetail\}>\s*<DetailModal/);
  assert.match(center, /<AlertBoundary onClose=\{\(\) => setToasts\(\[\]\)\}>\s*\{shown\.map/);
  assert.match(center, /<AlertBoundary><AlertList onPick=\{\(\) => setShow\(false\)\} \/><\/AlertBoundary>/);
  assert.match(intro, /<AlertBoundary><AlertList compact windowSeconds=\{INTRO_WINDOW_SECONDS\} emptyText="최근 1시간 경보 없음" \/><\/AlertBoundary>/);
});

test('picking an alert in the bell menu closes the menu before the detail opens', () => {
  const center = readFileSync(new URL('../src/components/AlertCenter.jsx', import.meta.url), 'utf8');
  assert.match(center, /onClick=\{\(\) => \{ onPick\?\.\(\); open\(item\); \}\}/);
  assert.match(center, /AlertList onPick=\{\(\) => setShow\(false\)\}/);
});

// 11-12 decision: the intro list shows the last hour only; the bell keeps the server's 200.
test('the intro list keeps alerts of the last hour, the boundary second included, and says when it is empty', () => {
  const now = T + 7200;
  const state = {...EMPTY, alerts: [alert({time: now - 3600}), alert({time: now - 3601}), alert({time: now - 10})],
                 gaps: [{seq: 99, kind: 'idle', start: now - 5000, end: now - 4000, text: '경보 조회 쉼 10:05~10:21'}]};
  assert.equal(INTRO_WINDOW_SECONDS, 3600);
  const recent = recentItems(listItems(state), now);
  assert.deepEqual(recent.map(i => i.time), [now - 10, now - 3600], 'exactly one hour old stays, one second more leaves; the old pause line too');
  assert.equal(listItems(state).length, 4, 'the bell list keeps everything');
  assert.deepEqual(recentItems(listItems(state), now + 3600 - 9), [], 'an hour later the list is empty');
  const center = readFileSync(new URL('../src/components/AlertCenter.jsx', import.meta.url), 'utf8');
  const intro = readFileSync(new URL('../src/pages/IntroPage.jsx', import.meta.url), 'utf8');
  assert.ok(center.includes('{emptyText}') && intro.includes('emptyText="최근 1시간 경보 없음"') && intro.includes('title="최근 경보" subtitle="최근 1시간"'));
});

// 11-06 rule, applied to stage 4 on 11-12: no "LAB" in any text the screens show.
test('no screen text of the alerts says "LAB"', () => {
  const read = file => readFileSync(new URL(file, import.meta.url), 'utf8');
  // String literals only, comments taken out first (a comment is not screen text).
  const strings = src => [...src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '').matchAll(/(['"`])((?:\\.|(?!\1).)*)\1/g)].map(m => m[2]).join('\n');
  for (const file of ['../src/lib/alerts.js', '../src/lib/alertBody.js', '../src/components/AlertCenter.jsx']) {
    assert.ok(!/\bLAB\b/.test(strings(read(file))), file);
  }
  const uncommented = src => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.ok(!/\bLAB\b/.test(uncommented(read('../src/pages/IntroPage.jsx'))), 'intro page: no LAB outside comments');
  const html = renderToStaticMarkup(alertBody(alert())) + oneLine({...EMPTY, alerts: [alert()]});
  assert.ok(!/\bLAB\b/.test(html));
});
