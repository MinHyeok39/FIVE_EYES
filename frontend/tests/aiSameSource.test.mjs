// 같은 출발지 AI 기록: 건수와 표가 같은 기록을 말하고, 지금 보고 있는 기록은 둘 다에서 빠진다. 뺀 뒤 0건이면 '다른 기록 없음'.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {sourceEmptyText, sourceExcludeKeys, sourceExcludedNote, sourceUrl} from '../src/lib/ml.js';

let server, SourceView;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  SourceView = (await server.ssrLoadModule('/src/components/AiSourceDialog.jsx')).AiSourceView;
});
after(() => server.close());

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const KEY = 'v1.fiveeyes_web.1795400000.' + 'a'.repeat(64);
const OTHER = 'v1.fiveeyes_web.1795400300.' + 'b'.repeat(64);
const view = data => renderToStaticMarkup(createElement(SourceView, {data, meta: null, range: '24h'}));

test('only web event keys are sent as the record on screen, once each', () => {
  assert.deepEqual(sourceExcludeKeys([KEY, KEY, null, undefined, '', 'v1.fiveeyes_ids.1.' + 'c'.repeat(64), OTHER]), [KEY, OTHER]);
  assert.deepEqual(sourceExcludeKeys(undefined), []);
  assert.equal(sourceUrl('203.0.113.7', '24h'), '/api/ml/source?src=203.0.113.7&range=24h');
  assert.equal(sourceUrl('203.0.113.7', '7d', [undefined]), '/api/ml/source?src=203.0.113.7&range=7d');
  assert.equal(sourceUrl('::1', '7d', [KEY, OTHER]), `/api/ml/source?src=%3A%3A1&range=7d&exclude=${KEY},${OTHER}`);
});

test('the texts say what was left out and what an empty table means', () => {
  assert.equal(sourceExcludedNote(0), '');
  assert.equal(sourceExcludedNote(1), '지금 보고 있는 기록 1건은 건수와 표에서 뺐습니다.');
  assert.equal(sourceEmptyText(1, null), '다른 기록 없음');
  assert.equal(sourceEmptyText(0, null), '이 기간에 38점 이상 기록 없음');
  assert.equal(sourceEmptyText(0, {threshold: 40}), '이 기간에 40점 이상 기록 없음');
});

test('no other record: "다른 기록 없음" in place of an empty table, with the note about the record left out', () => {
  const markup = view({counts: {}, recent: [], excluded: 1});
  assert.match(markup, /<p class="empty">다른 기록 없음<\/p>/);
  assert.match(markup, /지금 보고 있는 기록 1건은 건수와 표에서 뺐습니다\./);
  assert.match(markup, /이 출발지의 AI 38점 이상 요청 0건\(요청 단위 대조 아님\) · 최근 0행/);
  assert.doesNotMatch(markup, /<table/);
});

test('nothing left out and no row: the period has no record, and no note', () => {
  const markup = view({counts: {low: 3}, recent: []});
  assert.match(markup, /<p class="empty">이 기간에 38점 이상 기록 없음<\/p>/);
  assert.doesNotMatch(markup, /다른 기록 없음|뺐습니다|<table/);
});

test('other records: the count and the rows are of the same records, the one on screen is not among them', () => {
  const markup = view({counts: {suspect: 1}, excluded: 1, recent: [{event_key: OTHER, event_time: 1795400300, request: 'GET /b.php', risk: 61, evidence: []}]});
  assert.match(markup, /요청 1건\(요청 단위 대조 아님\) · 최근 1행/);
  assert.equal((markup.match(/<tr>/g) || []).length, 2);          // 머리 1 + 행 1
  assert.match(markup, /GET \/b\.php/);
  assert.match(markup, /지금 보고 있는 기록 1건은/);
  assert.doesNotMatch(markup, /class="empty"/);
});

test('the screens pass the record on screen: the event in the detail window, the score rows of an AI ticket, nothing from a summary line', () => {
  const dialog = read('../src/components/AiSourceDialog.jsx');
  assert.ok(dialog.includes('useApi(sourceUrl(src, range, exclude), auth)'));
  assert.equal((dialog.match(/<AiSourceBody src=\{src\} meta=\{meta\} exclude=\{exclude\} \/>/g) || []).length, 2);
  assert.ok(read('../src/components/DetailModal.jsx').includes('<AiSourcePanel src={aiSource} meta={ml.meta} exclude={[detail.event_key]}'));
  const page = read('../src/pages/TicketDetailPage.jsx');
  assert.ok(page.includes('openAiSource(src, (data.ai_scores || []).map(s => s.event_key))'));
  assert.ok(page.includes('onOpen={src => openAiSource(src)}'));
  assert.ok(page.includes('<AiSourceDialog src={aiSource} meta={meta} exclude={aiExclude}'));
});
