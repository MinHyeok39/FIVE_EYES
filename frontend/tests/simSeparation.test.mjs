// P7-1 directive 3-1: simulated values never reach a real-data panel. Only the map modules may import the simulation.
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
import {join, relative} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';

const SRC = fileURLToPath(new URL('../src/', import.meta.url));
const SIM_MODULES = /from\s+['"][^'"]*(attackSim|attackFlow)(\.js|\.json)?['"]/;
const ALLOWED = ['components/AttackMap.jsx', 'lib/attackFlow.js'];

function files(dir) {
  return readdirSync(dir).flatMap(name => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : /\.(jsx?|mjs)$/.test(name) ? [path] : [];
  });
}

test('the simulation is imported by the map modules only', () => {
  const importers = files(SRC).filter(f => SIM_MODULES.test(readFileSync(f, 'utf8'))).map(f => relative(SRC, f).split('\\').join('/')).sort();
  assert.deepEqual(importers.filter(f => !ALLOWED.includes(f)), []);
  assert.ok(importers.includes('components/AttackMap.jsx'));
});

test('the real-data helpers do not import the map at all', () => {
  for (const f of ['lib/introView.js', 'lib/status.js', 'lib/format.js', 'lib/useApi.js', 'components/Charts.jsx']) {
    const text = readFileSync(join(SRC, f), 'utf8');
    assert.ok(!/AttackMap|SimLegend|mapStage|attackSim|attackFlow/.test(text), f);
  }
});

test('no simulated value is drawn as HTML', () => {
  for (const f of files(SRC)) assert.ok(!readFileSync(f, 'utf8').includes('dangerouslySetInnerHTML'), relative(SRC, f));
});

// 10-6: no top badge; the map is labelled simulated by the status line, the footnote, the SIM marks and the help panel.
test('the intro says the map is simulated without a badge', () => {
  const intro = readFileSync(join(SRC, 'pages/IntroPage.jsx'), 'utf8');
  assert.ok(!intro.includes('sim-badge'));
  assert.ok(intro.includes("const SIM_ON_TEXT = '시연용 가상 데이터'"));
  assert.ok(intro.includes('공격 지도: {mapText}'), 'status line and presenting credit line');
  assert.ok(intro.includes('공격 지도는 시연용 가상 데이터'), 'footnote');
  assert.ok(intro.includes('aria-pressed={simOn}'), 'the simulation button shows its state');
});

// 10-6: the intro palette is scoped to .intro; the console tokens stay as they were.
test('the intro colours are set inside .intro only', () => {
  const tokens = readFileSync(join(SRC, 'styles/tokens.css'), 'utf8');
  assert.ok(tokens.includes('--accent: #22d3ee;') && tokens.includes('--text-3: #64748b;') && tokens.includes('--btn-bg: #06222b;'));
  const css = readFileSync(join(SRC, 'style.css'), 'utf8');
  const intro = css.slice(css.indexOf('/* Intro (P7-1)'), css.indexOf('/* Tickets */'));
  // 14:0x: a slight blue-grey; secondary text a step lighter; chart ticks lighter in the intro only.
  assert.ok(/\.intro \{[^}]*--accent: #5ab4d6;[^}]*--text-2: #a3b1c2;[^}]*--text-3: #8b9aab;[^}]*--hud-tick: #8b9aab;[^}]*--hud-bg: rgb\(15 23 34 \/ \.85\)/.test(intro));
  assert.ok(intro.includes('.intro .recharts-cartesian-axis-tick-value { fill: var(--hud-tick); }'));
  assert.ok(!css.slice(0, css.indexOf('/* Intro (P7-1)')).includes('--hud-tick'), 'the console never reads the intro tick colour');
  assert.ok(!/rgb\(4 12 34|#03070b|#0a3340|#040c22|#e0f7fa/.test(intro), 'no navy or cyan literal left in the intro block');
});
