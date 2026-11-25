// AI 후보 메뉴(2단계 P4 패치). 꺼져 있으면 메뉴가 11/19 main과 같다.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

let server, TopBar, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  TopBar = (await server.ssrLoadModule('/src/components/TopBar.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

const bar = aiMenu => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
  createElement(TopBar, {pathname: '/console', query: '', status: 'live', username: 'analyst', onLogout: () => {}, aiMenu})));
const links = markup => [...markup.matchAll(/<nav[^>]*>(.*?)<\/nav>/gs)][0][1].match(/href="[^"]*"/g);

test('off: the menu is the menu it was', () => {
  assert.equal(bar(undefined), bar(false));
  assert.deepEqual(links(bar(false)), ['/console', '/console/attackers', '/console/detections', '/console/firewall', '/console/web',
    '/console/events', '/console/mdr', '/console/tickets', '/console/escalations'].map(p => `href="${p}"`));
});

test('on: AI 후보 is added at the end', () => {
  const on = links(bar(true));
  assert.equal(on.length, 10);
  assert.equal(on.at(-1), 'href="/console/ai-candidates"');
});
