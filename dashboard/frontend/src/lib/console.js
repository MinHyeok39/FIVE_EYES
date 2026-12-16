import {createContext, useContext, useEffect} from 'react';
import {useApi} from './useApi';

export const ConsoleContext = createContext(null);
export const useConsole = () => useContext(ConsoleContext);

/** One API call of the current screen. Its state also feeds the LIVE badge and the last-search time in the layout. */
/** ownQuery: in place of the console filters' query (the event list in an alert's range). */
export function useData(path, extra, ownQuery) {
  const {auth, tick, query, report} = useConsole();
  const url = path === null ? null : `${path}${path.includes('?') ? '&' : '?'}${extra ? extra + '&' : ''}${ownQuery || query}`;
  const state = useApi(url, auth, tick);
  useEffect(() => {
    if (url) report(url, state);
  }, [url, state, report]);
  return state;
}
