import {useEffect, useState} from 'react';
import {api} from '../api';

/**
 * A null url means "do not fetch". A response only counts for the url it answered,
 * so old numbers never appear under new filters. A refresh of the same url keeps them until it returns.
 */
export function useApi(url, auth, tick = 0) {
  const [state, setState] = useState({url: null, data: null, error: '', loading: false});
  useEffect(() => {
    if (!url) return;
    const c = new AbortController();
    setState(s => ({url, data: s.url === url ? s.data : null, error: '', loading: true}));
    api(url, auth, c.signal)
      .then(data => { if (!c.signal.aborted) setState({url, data, error: '', loading: false}); })
      .catch(e => { if (!c.signal.aborted) setState({url, data: null, error: e.message, errorStatus: e.status, loading: false}); });
    return () => c.abort();
  }, [url, auth, tick]);
  if (!url) return {data: null, error: '', loading: false};
  return state.url === url ? state : {data: null, error: '', loading: true};
}
