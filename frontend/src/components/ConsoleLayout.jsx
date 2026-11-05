import {Suspense, lazy, useCallback, useEffect, useMemo, useState} from 'react';
import {AlertTriangle} from 'lucide-react';
import ErrorBoundary from './ErrorBoundary';
import FilterBar from './FilterBar';
import TopBar, {MENU} from './TopBar';
import {apiParams, filterParams, parseFilters, withQuery} from '../lib/filters';
import {date, sidTerm} from '../lib/format';
import {navigate} from '../lib/router';
import {useApi} from '../lib/useApi';

const OverviewPage = lazy(() => import('../pages/OverviewPage'));
const AttackersPage = lazy(() => import('../pages/AttackersPage'));
const DetectionsPage = lazy(() => import('../pages/DetectionsPage'));
const FirewallPage = lazy(() => import('../pages/FirewallPage'));
const WebPage = lazy(() => import('../pages/WebPage'));
const EventsPage = lazy(() => import('../pages/EventsPage'));

const EVENTS_PATH = '/console/events';
const ATTACKERS_PATH = '/console/attackers';

export default function ConsoleLayout({auth, username, pathname, search, onLogout}) {
  const [auto, setAuto] = useState(true), [tick, setTick] = useState(0);
  const filters = useMemo(() => parseFilters(search), [search]);
  const eventParams = useMemo(() => {
    const p = new URLSearchParams(search);
    return {source: p.get('source') || 'all', q: p.get('q') || '', offset: Math.max(0, Number(p.get('offset')) || 0)};
  }, [search]);

  const onEvents = pathname === EVENTS_PATH, known = MENU.some(([path]) => path === pathname);
  // /api/overview takes a preset range only. A custom period is never answered with a preset's numbers.
  const overviewUrl = !known || pathname === ATTACKERS_PATH || filters.custom ? null : '/api/overview?range=' + filters.range;
  const eventsUrl = onEvents ? '/api/events?' + new URLSearchParams([...apiParams(filters), ['source', eventParams.source], ['q', eventParams.q], ['offset', eventParams.offset], ['limit', 50]]) : null;

  const overview = useApi(overviewUrl, auth, tick);
  const events = useApi(eventsUrl, auth, tick);
  const options = useApi('/api/filters', auth);

  useEffect(() => {
    if (!auto) return;
    const timer = setInterval(() => setTick(t => t + 1), 60000);
    return () => clearInterval(timer);
  }, [auto]);

  const go = useCallback((path, f, extra = {}) => {
    const p = filterParams(f);
    Object.entries(extra).forEach(([k, v]) => { if (v && v !== 'all') p.set(k, v); });
    navigate(withQuery(path, p));
  }, []);
  const changeFilters = patch => {
    const extra = onEvents ? {source: eventParams.source, q: eventParams.q} : {};
    go(pathname, {...filters, ...patch}, extra);
  };
  const resetFilters = () => go(pathname, parseFilters(''));
  const changeEventParams = patch => go(pathname, filters, {...eventParams, ...patch});
  const pickSid = s => go(EVENTS_PATH, filters, {source: 'fiveeyes_ids', q: sidTerm(s)});

  const error = overview.error || events.error;
  const mode = overview.data?.mode || events.data?.mode;
  const fetching = overviewUrl || eventsUrl;
  const status = error ? 'error' : mode || (fetching ? 'connecting' : 'idle');
  const lastSearch = overview.data?.generated_at || events.data?.generated_at;
  const missing = overview.data?.missing_indexes || [];
  const title = MENU.find(([path]) => path === pathname)?.[2] || '화면 없음';
  const legacyPanels = known && !onEvents && pathname !== ATTACKERS_PATH;
  const query = withQuery('', filterParams(filters));

  const page = () => {
    if (!known) return <p className="empty">없는 화면입니다.</p>;
    if (pathname === ATTACKERS_PATH) return <AttackersPage />;
    if (onEvents) return <EventsPage events={events.data} overview={overview.data} query={eventParams.q} source={eventParams.source} offset={eventParams.offset} onEventParams={changeEventParams} resetKey={eventsUrl} />;
    if (filters.custom) return null;
    if (pathname === '/console') return <OverviewPage data={overview.data} />;
    if (pathname === '/console/detections') return <DetectionsPage data={overview.data} onPickSid={pickSid} />;
    if (pathname === '/console/firewall') return <FirewallPage data={overview.data} />;
    return <WebPage data={overview.data} />;
  };

  return (
    <div className="console">
      <TopBar pathname={pathname} query={query} status={status} username={username} onLogout={onLogout} />
      <main>
        <div className="console-head">
          <div className="title-row">
            <div>
              <h1>{title}</h1>
              <span className="subline">
                FIVE_EYES LAB · {lastSearch ? '마지막 검색 ' + date(lastSearch) : '검색 기록 없음'} ·
                <label><input type="checkbox" checked={auto} onChange={e => setAuto(e.target.checked)} /> 60초 자동 갱신</label>
              </span>
            </div>
            <FilterBar filters={filters} options={options.data} onChange={changeFilters} onReset={resetFilters} loading={overview.loading || events.loading} onRefresh={() => setTick(t => t + 1)} />
          </div>
        </div>
        {mode === 'demo' && <div className="warning">데모 데이터입니다. 실제 환경과 연결되지 않았습니다.</div>}
        {error && <div className="error" role="alert"><AlertTriangle size={17} />{error} · 현재 데이터를 확인할 수 없습니다.</div>}
        {options.error && <div className="warning">필터 목록을 불러오지 못했습니다: {options.error}</div>}
        {missing.length > 0 && <div className="warning">선택 기간에 결과가 없는 인덱스: {missing.join(', ')}. 수집 상태 또는 계정 접근 권한을 확인하세요.</div>}
        {legacyPanels && (filters.custom
          ? <div className="notice">이 화면은 아직 사용자 지정 기간을 조회하지 않습니다(P3 예정). 이벤트 메뉴에서는 지정한 기간으로 조회됩니다.</div>
          : <div className="notice">이 화면의 수치는 기간 프리셋만 반영합니다. 공격자·시스템 트래픽 제외 등 다른 필터는 P3 전까지 이벤트 메뉴에만 적용됩니다.</div>)}
        <ErrorBoundary key={pathname}><Suspense fallback={<p className="empty">화면을 불러오는 중…</p>}>{page()}</Suspense></ErrorBoundary>
        <footer>FIVE_EYES / SECURITY OPERATIONS <span>pfSense · Snort · Suricata · Apache</span></footer>
      </main>
    </div>
  );
}
