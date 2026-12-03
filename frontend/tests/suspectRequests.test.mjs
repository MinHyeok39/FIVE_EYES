// 2026-12-03: the screen that was called 'AI 후보' is shown as '의심 요청' — the menu, the screen's title and the top
// bar's path — and its second tab as '오탐 모음 · 재학습 후보'. Only the words on the screen changed: the address, the
// API, the CSV file's name, the code's own names and the other AI words ('AI 위험도', 'AI 미탐 의심 티켓') are as they were.
// The first tab keeps its name '룰 후보': it lists tickets already judged a true positive, so it is not a waiting list.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {AI_MENU, MENU, crumbsOf, menuGroups} from '../src/lib/menu.js';
import {AI_CANDIDATES_PATH, CANDIDATE_KINDS, CANDIDATE_NOTE, verdictNote} from '../src/lib/ml.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

test('the menu item, the screen title and the path say 의심 요청; the address is the one it was', () => {
  assert.deepEqual(AI_MENU, ['/console/ai-candidates', '의심 요청', '의심 요청']);
  assert.equal(AI_CANDIDATES_PATH, AI_MENU[0]);
  assert.deepEqual(crumbsOf(AI_MENU[0], [...MENU, AI_MENU]), {group: 'AI', label: '의심 요청'});
  assert.deepEqual(menuGroups([...MENU, AI_MENU]).at(-1), {title: 'AI', items: [AI_MENU]});
  // one source for the three places: the layout's title and the panel's title read the menu's
  assert.match(read('../src/components/ConsoleLayout.jsx'), /aiCandidatesRoute \? AI_MENU\[2\] :/);
  assert.match(read('../src/pages/AiCandidatesPage.jsx'), /<Panel title=\{AI_MENU\[2\]\} subtitle=\{CANDIDATE_NOTE\}>/);
});

test('the tabs: 룰 후보 as before, the second one 오탐 모음 · 재학습 후보', () => {
  assert.deepEqual(CANDIDATE_KINDS, {rule: '룰 후보', normal: '오탐 모음 · 재학습 후보'});
  assert.deepEqual(Object.keys(CANDIDATE_KINDS), ['rule', 'normal'], 'the kinds the API knows, in the tabs\' order');
});

test('why the first tab is not a waiting list: both tabs hold judged tickets only (the server\'s list rule)', () => {
  const store = read('../../backend/app/tickets.py');
  assert.match(store, /^AI_CANDIDATE_VERDICTS = dict\(rule=\('true_positive',\), normal=\('false_positive', 'benign'\)\)$/m);
  assert.match(store, /WHERE t\.origin=\? AND t\.verdict IN \(\{marks\}\) ORDER BY t\.updated_at DESC/);
  assert.equal(CANDIDATE_NOTE, '사람이 판정한 티켓에서 자동으로 모입니다. 이 목록은 전달용이며 학습에 자동으로 쓰지 않습니다.');
});

test('not renamed: the API, the CSV file, the code\'s names and the other AI words', () => {
  const page = read('../src/pages/AiCandidatesPage.jsx');
  assert.match(page, /useApi\(`\/api\/ml\/candidates\?kind=\$\{kind\}&format=json`, auth, tick\)/);
  assert.match(page, /apiDownload\(`\/api\/ml\/candidates\?kind=\$\{kind\}&format=csv`, auth, `ai-candidates-\$\{kind\}\.csv`\)/);
  assert.match(page, /export default function AiCandidatesPage\(\)/);
  assert.match(read('../../backend/app/ml_routes.py'), /name = f"ai-candidates-\{kind\}-\{datetime\.now\(\)\.strftime\('%Y%m%d'\)\}\.csv"/);
  const ml = read('../src/lib/ml.js');
  assert.ok(ml.includes('AI 위험도') && ml.includes('AI 미탐 의심 티켓'));
  // the notes under a verdict still name the lists the way they did (left as they were, reported)
  assert.equal(verdictNote({origin: 'ai_suspect', verdict: 'true_positive'}), '룰 후보 목록에 올라갑니다(IPS 담당 전달용)');
  assert.equal(verdictNote({origin: 'ai_suspect', verdict: 'benign'}), '재학습 정상 후보 목록에 올라갑니다(자동 학습 안 함)');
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
  assert.match(side, /<a href="\/console\/ai-candidates" class="nav-item" aria-current="page">.*?<span class="nav-label nav-more">의심 요청<\/span>/s);
  assert.ok(!side.includes('AI 후보'));
  const page = html(AiCandidatesPage, {});
  assert.match(page, /<h2 class="panel-title">의심 요청<span class="sep">\|<\/span>/);
  assert.match(page, /<button type="button" aria-pressed="true">룰 후보<\/button><button type="button" aria-pressed="false">오탐 모음 · 재학습 후보<\/button>/);
  assert.ok(!page.includes('AI 후보') && !page.includes('재학습 정상 후보'));
});
