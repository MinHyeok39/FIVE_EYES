import {useEffect, useState} from 'react';
import {cssMotion, enterDuration, markBusy, reducedMotion, routeMotion, tabHidden} from './motion';
import {takeLead} from './routeLeave';

/**
 * The console layout's entrance state, {phase, lead}. `key` is the menu item the address belongs to.
 * phase is 'enter' from the very render in which the key changed (or the console first mounted) until the entrance is
 * over, and 'idle' otherwise; the layout writes it on <main>, where styles/motion.css and screen checks read it.
 * lead is true when a leaving fade runs first (lib/routeLeave), so the entrance waits for it.
 * A 60 s refresh, a filter or period change, a toast or a modal never changes the key, so nothing replays.
 */
export function useRouteMotion(key) {
  const start = (prevKey, first) => {
    const lead = takeLead();
    const phase = routeMotion(prevKey, key, {first, reduced: reducedMotion(), hidden: tabHidden()}) || 'idle';
    return {key, phase, lead: phase === 'enter' && lead};
  };
  const [state, setState] = useState(() => ({...start(undefined, true), run: 0}));
  let now = state;
  if (state.key !== key) {  // decided while rendering, so the new screen's first frame already carries 'enter'
    now = {...start(state.key, false), run: state.run + 1};
    setState(now);
  }
  useEffect(() => {
    if (now.phase !== 'enter') return undefined;
    const done = markBusy();
    const timer = setTimeout(() => setState(s => (s.run === now.run ? {...s, phase: 'idle', lead: false} : s)), enterDuration(cssMotion(), now.lead));
    return () => {
      clearTimeout(timer);
      done();
    };
  }, [now.run, now.phase]);
  return now;
}
