import {useEffect, useSyncExternalStore} from 'react';
import {endTransition, enterShape, subscribeTransition, transitionState} from '../lib/transition';

/**
 * The entry cover, drawn above everything. App renders it outside the route outlet, so it stays through the
 * intro → console swap; the console is already mounted underneath. It ends by itself when its animation is over, and
 * at once on Esc, on a click, or when the tab gets hidden. Decorative only: hidden from assistive tech, no text.
 */
export default function TransitionOverlay() {
  const st = useSyncExternalStore(subscribeTransition, transitionState, transitionState);
  useEffect(() => {
    if (!st.active) return undefined;
    const onKey = e => {
      if (e.key === 'Escape') endTransition();
    };
    const onHide = () => {
      if (document.hidden) endTransition();
    };
    window.addEventListener('keydown', onKey);
    document.addEventListener('visibilitychange', onHide);
    return () => {
      window.removeEventListener('keydown', onKey);
      document.removeEventListener('visibilitychange', onHide);
    };
  }, [st.active]);
  if (!st.active) return null;
  const {x, y, r} = st.origin;
  return (
    <div className="enter-fx" data-fx={enterShape()} aria-hidden="true" style={{'--enter-x': `${x}px`, '--enter-y': `${y}px`, '--enter-end': `${r}px`}}
         onClick={() => endTransition()} onAnimationEnd={() => endTransition()} />
  );
}
