// 2026-12-03: the screen that was called 'AI 후보' is shown as '탐지 개선 후보' — the menu, the screen's title, the top
// bar's path and the link to it in a ticket's AI panel — and its second tab as '오탐 모음 · 재학습 후보'. Only the words
// on the screen changed: the address, the API, the CSV file's name, the code's own names and the other AI words
// ('AI 위험도', 'AI 미탐 의심 티켓') are as they were.
// The first tab keeps its name '룰 후보': it lists tickets already judged a true positive, so it is not a waiting list.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync, readdirSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {AI_MENU, MENU, crumbsOf, menuGroups} from '../src/lib/menu.js';
import {AI_CANDIDATES_PATH, CANDIDATE_KINDS, CANDIDATE_NOTE, verdictNote} from '../src/lib/ml.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

test('the menu item, the screen title and the path say 탐지 개선 후보; the address is the one it was', () => {
  assert.deepEqual(AI_MENU, ['/console/ai-candidates', '탐지 개선 후보', '탐지 개선 후보']);
  assert.equal(AI_CANDIDATES_PATH, AI_MENU[0]);
  assert.deepEqual(crumbsOf(AI_MENU[0], [...MENU, AI_MENU]), {group: '개선', label: '탐지 개선 후보'});
  assert.deepEqual(menuGroups([...MENU, AI_MENU]).at(-1), {title: '개선', items: [AI_MENU]});
  // one source for the three places: the layout's title and the panel's title read the menu's
  assert.match(read('../src/components/ConsoleLayout.jsx'), /aiCandidatesRoute \? AI_MENU\[2\] :/);
  assert.match(read('../src/pages/AiCandidatesPage.jsx'), /<Panel title=\{AI_MENU\[2\]\} subtitle=\{CANDIDATE_NOTE\}>/);
});

test('the tabs: 룰 후보 as before, the second one 오탐 모음 · 재학습 후보', () => {
  // 12/4 Dashboard 수치 칸: 셋째 탭 '판정 대기'가 생겼다(AI 의심 요청 칸의 '판정 대기'가 연다). 앞 두 탭은 그대로다.
  assert.deepEqual(CANDIDATE_KINDS, {rule: '룰 후보', normal: '오탐 모음 · 재학습 후보', pending: '판정 대기'});
  assert.deepEqual(Object.keys(CANDIDATE_KINDS), ['rule', 'normal', 'pending'], 'the kinds the API knows, in the tabs\' order');
});

test('why the first tab is not a waiting list: both tabs hold judged tickets only (the server\'s list rule)', () => {
  const store = read('../../backend/app/tickets.py');
  // 12/4: 판정 전 티켓은 셋째 탭(pending)에만 나온다. 앞 두 탭의 규칙은 그대로다.
  assert.match(store, /^AI_CANDIDATE_VERDICTS = dict\(rule=\('true_positive',\), normal=\('false_positive', 'benign'\), pending=\('pending',\)\)$/m);
  assert.match(store, /WHERE t\.origin=\? AND t\.verdict IN \(\{marks\}\) ORDER BY t\.updated_at DESC/);
  assert.equal(CANDIDATE_NOTE, 'AI 미탐 의심 티켓 중 사람이 판정한 것에서 자동으로 모입니다. 이 목록은 전달용이며 학습에 자동으로 쓰지 않습니다.');
});

test('not renamed: the API, the CSV file, the code\'s names and the other AI words', () => {
  const page = read('../src/pages/AiCandidatesPage.jsx');
  assert.match(page, /useApi\(`\/api\/ml\/candidates\?kind=\$\{kind\}&format=json`, auth, tick\)/);
  assert.match(page, /apiDownload\(`\/api\/ml\/candidates\?kind=\$\{kind\}&format=csv`, auth, `ai-candidates-\$\{kind\}\.csv`\)/);
  assert.match(page, /export default function AiCandidatesPage\(\)/);
  assert.match(read('../../backend/app/ml_routes.py'), /name = f"ai-candidates-\{kind\}-\{datetime\.now\(\)\.strftime\('%Y%m%d'\)\}\.csv"/);
  const ml = read('../src/lib/ml.js');
  assert.ok(ml.includes('AI 위험도') && ml.includes('AI 미탐 의심 티켓'));
});

test('the note under a verdict names the tab the ticket goes to, and its link says where it leads', () => {
  assert.equal(verdictNote({origin: 'ai_suspect', verdict: 'true_positive'}), '룰 후보 목록에 올라갑니다(IPS 담당 전달용)');
  for (const verdict of ['benign', 'false_positive']) {
    assert.equal(verdictNote({origin: 'ai_suspect', verdict}), '오탐 모음 · 재학습 후보 탭에 올라갑니다(자동 학습 안 함)');
  }
  assert.ok(verdictNote({origin: 'ai_suspect', verdict: 'benign'}).startsWith(CANDIDATE_KINDS.normal + ' 탭'), 'the tab\'s own name');
  assert.match(read('../src/components/AiPanel.jsx'), /<Link to=\{`\$\{AI_CANDIDATES_PATH\}\?kind=\$\{kind\}`\}>탐지 개선 후보 보기<\/Link>/);
});

const sources = (dir = new URL('../src/', import.meta.url)) => readdirSync(dir, {withFileTypes: true}).flatMap(entry => {
  const url = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir);
  return entry.isDirectory() ? sources(url) : /\.(js|jsx)$/.test(entry.name) ? [url] : [];
});

test('the earlier names are on no screen any more (comments apart)', () => {
  const left = [];
  for (const url of sources()) {
    readFileSync(url, 'utf8').split('\n').forEach((line, i) => {
      const code = line.replace(/\/\/.*$/, '').replace(/\{\/\*.*?\*\/\}/g, '');
      if (/^\s*(\*|\/\*)/.test(code)) return;
      // 12/4: 'AI 의심 요청'은 Dashboard 수치 칸 이름(팀장 지정)이고, 옛 메뉴 이름 '의심 요청'(→ 탐지 개선 후보)과는 다른 것이다.
      if (/AI 후보|(?<!AI )의심 요청|재학습 정상 후보/.test(code)) left.push(`${url.pathname.split('/src/')[1]}:${i + 1}`);
    });
  }
  assert.deepEqual(left, []);
});

let server, Sidebar, AiCandidatesPage, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
  AiCandidatesPage = (await server.ssrLoadModule('/src/pages/AiCandidatesPage.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());
const html = (component, props) => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: '', rawSearch: '', tick: 0}}, createElement(component, props)));

test('on the screen: the sidebar\'s link and the screen\'s panel carry the new words', () => {
  const side = html(Sidebar, {pathname: AI_MENU[0], query: '', aiMenu: true});
  assert.match(side, /<a href="\/console\/ai-candidates" class="nav-item" aria-current="page">.*?<span class="nav-label nav-more">탐지 개선 후보<\/span>/s);
  assert.ok(!side.includes('AI 후보'));
  const page = html(AiCandidatesPage, {});
  assert.match(page, /<h2 class="panel-title">탐지 개선 후보<span class="sep">\|<\/span>/);
  assert.match(page, /<button type="button" aria-pressed="true">룰 후보<\/button><button type="button" aria-pressed="false">오탐 모음 · 재학습 후보<\/button>/);
  assert.ok(!page.includes('AI 후보') && !page.includes('의심 요청') && !page.includes('재학습 정상 후보'));
});

// 2026-12-03, later the same day: the sidebar's last group is titled '개선' (it was 'AI'). The title only — the groups'
// order, the items, their names and their addresses are as they were. The top bar's path shows the same group name.
test('the sidebar\'s last group is titled 개선; the order, the items\' names and the addresses are as they were', () => {
  const groups = menuGroups([...MENU, AI_MENU]);
  assert.deepEqual(groups.map(g => g.title), ['현황', '분석', '단말', '대응', '개선']);
  assert.deepEqual(groups.flatMap(g => g.items), [...MENU, AI_MENU], 'every item once, in the menu\'s order');
  assert.deepEqual([...MENU, AI_MENU].map(([path, label]) => `${path} ${label}`), [
    '/console Dashboard', '/console/attackers 공격자', '/console/detections 탐지', '/console/firewall 방화벽', '/console/web 웹', '/console/events 이벤트',
    '/console/mdr 단말 탐지(MDR)', '/console/tickets 티켓', '/console/escalations CERT 이관', '/console/ai-candidates 탐지 개선 후보']);
  const side = html(Sidebar, {pathname: '/console', query: '', aiMenu: true});
  assert.match(side, /<div class="nav-group" role="group" aria-label="개선"><span class="nav-group-title" aria-hidden="true"><span class="nav-more">개선<\/span><\/span>/);
  assert.ok(!/aria-label="AI"|<span class="nav-more">AI<\/span>/.test(side), 'the old title is gone');
  assert.ok(!html(Sidebar, {pathname: '/console', query: '', aiMenu: false}).includes('aria-label="개선"'), 'no group without its item');
});
