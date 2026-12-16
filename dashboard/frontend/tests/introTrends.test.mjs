// P7-2 decision 2: in the intro's tab mode (trend area under 660 px) the hidden trend chart is not drawn at all, so recharts
// never measures a 0×0 box ("width(0) and height(0)"). The JS threshold must be the container query's.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const page = readFileSync(new URL('../src/pages/IntroPage.jsx', import.meta.url), 'utf8');
const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');

test('the tab mode threshold in the page is the container query\'s', () => {
  const query = /@container hud-trends \(width < (\d+)px\)/.exec(css);
  const constant = /const TREND_TABS_BELOW = (\d+);/.exec(page);
  assert.ok(query && constant);
  assert.equal(constant[1], query[1]);
});

test('a trend chart is mounted only when drawn: both side by side, only the selected one in tab mode', () => {
  assert.ok(page.includes('{drawn && <StackedArea'));
  assert.ok(page.includes('const drawn = id => width > 0 && (width >= TREND_TABS_BELOW || shown === id);'));
  assert.ok(page.includes('drawn={drawn(t.id)}'));
});
