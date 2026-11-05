import {useMemo, useSyncExternalStore} from 'react';

const listeners = new Set();
const notify = () => listeners.forEach(fn => fn());
const snapshot = () => window.location.pathname + window.location.search;

function subscribe(fn) {
  listeners.add(fn);
  window.addEventListener('popstate', fn);
  return () => {
    listeners.delete(fn);
    window.removeEventListener('popstate', fn);
  };
}

export function navigate(to, {replace = false} = {}) {
  const pathChanged = new URL(to, window.location.origin).pathname !== window.location.pathname;
  window.history[replace ? 'replaceState' : 'pushState'](null, '', to);
  notify();
  if (pathChanged) window.scrollTo(0, 0);
}

export function useLocation() {
  const current = useSyncExternalStore(subscribe, snapshot);
  return useMemo(() => {
    const url = new URL(current, window.location.origin);
    return {pathname: url.pathname.replace(/\/+$/, '') || '/', search: url.search};
  }, [current]);
}
