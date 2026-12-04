import {Suspense, lazy, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState} from 'react';
import {AlertTriangle} from 'lucide-react';
import {api} from '../api';
import {AlertBoundary} from './AlertCenter';
import DetailModal from './DetailModal';
import ErrorBoundary from './ErrorBoundary';
import FilterBar, {RefreshGroup} from './FilterBar';
import Sidebar from './Sidebar';
import TopBar from './TopBar';
import {ConsoleContext} from '../lib/console';
import {ALERT_RANGE_KEYS, alertDetail} from '../lib/alerts';
import {apiParams, filterParams, parseFilters, withQuery} from '../lib/filters';
import {connectionStatus, healthStatus} from '../lib/status';
import {reportDates} from '../lib/dailyReport';
import {sidTerm} from '../lib/format';
import {AI_MENU, MENU, menuKey, screenNote} from '../lib/menu';
import {AI_CANDIDATES_PATH, AI_SUSPECT} from '../lib/ml';
import {ML_META_PATH, liveMeta} from '../lib/useMl';
import {navigate} from '../lib/router';
import {useApi} from '../lib/useApi';
import {useNavPin} from '../lib/useNav';
import {useRouteMotion} from '../lib/useRouteMotion';
import {watchReveal} from '../lib/reveal';

const PAGES = {
  '/console': lazy(() => import('../pages/OverviewPage')),
  '/console/attackers': lazy(() => import('../pages/AttackersPage')),
  '/console/detections': lazy(() => import('../pages/DetectionsPage')),
  '/console/firewall': lazy(() => import('../pages/FirewallPage')),
  '/console/web': lazy(() => import('../pages/WebPage')),
  '/console/events': lazy(() => import('../pages/EventsPage')),
  '/console/mdr': lazy(() => import('../pages/MdrDetectionsPage')),
};
const MDR_PATH = '/console/mdr';
const TicketsPage = lazy(() => import('../pages/TicketsPage'));
const TicketDetailPage = lazy(() => import('../pages/TicketDetailPage'));
const EVENTS_PATH = '/console/events';
const EscalationsPage = lazy(() => import('../pages/EscalationsPage'));
const DailyReportDialog = lazy(() => import('./DailyReportDialog'));
// AI 후보 목록(실시간 연동 2단계 E4): 티켓 저장소만 읽는 화면이라 티켓 화면처럼 필터 줄이 없다.
const AiCandidatesPage = lazy(() => import('../pages/AiCandidatesPage'));
const ESCALATIONS_PATH = '/console/escalations';
const TICKET_PATH = /^\/console\/tickets(?:\/([^/]+))?$/;
const TOAST_MS = 7000;
const ROUTE_MENU = [...MENU, AI_MENU];

export default function ConsoleLayout({auth, username, pathname, search, onLogout}) {
  const [auto, setAuto] = useState(true), [tick, setTick] = useState(0), [reports, setReports] = useState({}), [detail, setDetail] = useState(null);
  const filters = useMemo(() => parseFilters(search), [search]);
  // Entrance motion, keyed by the menu item: a ticket's detail, a 60 s refresh or a filter change never replays it.
  const routeKey = menuKey(pathname, ROUTE_MENU) ?? pathname;
  const routeMotion = useRouteMotion(routeKey);
  // The sidebar's pin (lib/useNav). The page makes room for a sidebar that is merely open too, but that is a rule of
  // styles/shell.css that reads the sidebar's own state: opening and folding it renders nothing of the page again.
  const navPin = useNavPin();
  const eventParams = useMemo(() => {
    const p = new URLSearchParams(search);
    return {source: p.get('source') || 'all', q: p.get('q') || '', offset: Math.max(0, Number(p.get('offset')) || 0),
            ai: p.get('ai') === AI_SUSPECT ? AI_SUSPECT : '', ...Object.fromEntries(ALERT_RANGE_KEYS.map(k => [k, p.get(k) || '']))};
  }, [search]);
  const [ticketTick, setTicketTick] = useState(0);
  const options = useApi('/api/filters', auth);
  const mlMeta = liveMeta(useApi(ML_META_PATH, auth).data);  // AI 후보 메뉴를 보일지만 정한다(Splunk 0회)
  // Read directly: a ticket store failure must not look like a Splunk failure in the layout's status.
  const ticketStats = useApi('/api/tickets/stats', auth, `${tick}-${ticketTick}`);
  const ticketsChanged = useCallback(() => setTicketTick(t => t + 1), []);
  const [toast, setToast] = useState(null);
  // The draft outlives the window, so closing it by mistake keeps the day and the typed comment.
  const [dailyOpen, setDailyOpen] = useState(false), [dailyDraft, setDailyDraft] = useState(() => ({day: reportDates().yesterday, comment: ''}));
  const dailyButton = useRef(null);
  const closeDaily = useCallback(() => { setDailyOpen(false); dailyButton.current?.focus(); }, []);
  const openDaily = useCallback(() => setDailyOpen(true), []);
  const showToast = useCallback((text, tone = 'ok') => setToast({text, tone}), []);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), TOAST_MS);
    return () => clearTimeout(timer);
  }, [toast]);
  const query = useMemo(() => apiParams(filters).toString(), [filters]);

  useEffect(() => {
    if (!auto) return;
    const timer = setInterval(() => setTick(t => t + 1), 60000);
    return () => clearInterval(timer);
  }, [auto]);
  useEffect(() => { setReports({}); setDetail(null); }, [pathname, search]);

  const report = useCallback((url, state) => setReports(r => (r[url] === state ? r : {...r, [url]: state})), []);
  const go = (path, f, extra = {}) => {
    const p = filterParams(f);
    Object.entries(extra).forEach(([k, v]) => { if (v && v !== 'all') p.set(k, v); });
    navigate(withQuery(path, p));
  };
  const onEvents = pathname === EVENTS_PATH;
  const changeFilters = patch => go(pathname, {...filters, ...patch}, onEvents ? {source: eventParams.source, q: eventParams.q, ai: eventParams.ai, ...Object.fromEntries(ALERT_RANGE_KEYS.map(k => [k, eventParams[k]]))} : {});
  const changeEventParams = patch => go(pathname, filters, {...eventParams, ...patch});
  const eventsHref = (patch = {}, extra = {}) => {
    const p = filterParams({...filters, ...patch});
    Object.entries({...extra, ...(patch.q ? {q: patch.q} : {})}).forEach(([k, v]) => { if (v && v !== 'all') p.set(k, v); });
    p.delete('offset');
    return withQuery(EVENTS_PATH, p);
  };
  const openDetail = useCallback((row, isCross, extra) => setDetail({row, isCross, evidence: Boolean(extra?.evidence)}), []);
  const closeDetail = useCallback(() => setDetail(null), []);
  // A real-time alert opens here (?alert=<id>, stage 4): its latest event, read back from Splunk, in the usual detail with
  // the same source, same SID and ticket buttons. Declared after the reset above, so the detail is not cleared again.
  const alertId = useMemo(() => new URLSearchParams(search).get('alert') || '', [search]);
  useEffect(() => {
    if (!alertId) return;
    let live = true;
    api(`/api/alerts/${encodeURIComponent(alertId)}/event`, auth)
      .then(d => { if (live) setDetail(alertDetail(d.row)); })
      .catch(e => { if (live) showToast(`경보 상세를 열지 못했습니다: ${e.message}`, 'warn'); });
    return () => { live = false; };
  }, [alertId, auth, showToast]);

  const states = Object.values(reports);
  const failure = states.find(s => s.error)?.error;
  const loading = states.some(s => s.loading);
  const answered = states.map(s => s.data).filter(Boolean);
  const mode = answered.find(d => d.mode)?.mode?.toLowerCase();
  const lastSearch = answered.map(d => d.generated_at).filter(Boolean).sort().at(-1);
  const missing = [...new Set(answered.flatMap(d => d.missing_indexes || []))];
  const ticketRoute = TICKET_PATH.exec(pathname);
  const escalationRoute = pathname === ESCALATIONS_PATH;
  const aiCandidatesRoute = pathname === AI_CANDIDATES_PATH;
  const storeRoute = Boolean(ticketRoute) || escalationRoute || aiCandidatesRoute;
  const health = useApi(storeRoute ? '/api/health' : null, auth, tick);
  const mdrRoute = pathname === MDR_PATH;
  // SIEM 연결 상태(2026-12-04, sidebar line + the top bar's chip when lost): decided as the old badge was, by the screen's own
  // Splunk calls. The ticket screens search nothing, so there one /api/health answer (a makeresults search, on the screen's
  // refresh) decides it. Until a screen has decided, the last state stays with the time it was decided.
  const siemNow = storeRoute ? healthStatus(health) : connectionStatus(states, mode);
  const siemSettled = storeRoute ? !health.loading : !loading;
  const [siem, setSiem] = useState({status: 'connecting', checkedAt: null});
  const [storeAt, setStoreAt] = useState(null);  // when the ticket store last answered (epoch s), the ticket screens' 마지막 조회
  useEffect(() => {
    if (ticketStats.data && !ticketStats.loading) setStoreAt(Math.floor(Date.now() / 1000));
  }, [ticketStats.data, ticketStats.loading]);
  useEffect(() => {
    if (siemSettled && siemNow !== 'connecting') setSiem({status: siemNow, checkedAt: Date.now()});
  }, [siemSettled, siemNow]);  // a refresh turns siemSettled off and on again, so the time moves with each answer
  const title = escalationRoute ? 'CERT 이관 현황' : aiCandidatesRoute ? AI_MENU[2] : ticketRoute?.[1] ? '티켓 상세' : MENU.find(([path]) => path === pathname)?.[2] || '화면 없음';
  // Staged entrance (styles/motion.css): while it runs the title is split into letters that rise one by one, and the
  // screen's boxes are numbered so that they come in left to right, top to bottom (lib/reveal). At rest, and where
  // there is no window, the title is its plain text.
  const titleLetters = routeMotion.phase === 'enter' && typeof window !== 'undefined' ? [...title] : null;
  // The filter row (2026-12-04) carries the refresh group too: refresh, the last search's time (the date in its tooltip) and the
  // 60 s switch. The Dashboard is such a screen: since
  // 2026-12-04 its head is the other screens' head (title row with the filter row at its right, its line under it), and the bar
  // above the page is the plain bar of every screen.
  const hasFilterBar = !storeRoute && !mdrRoute;
  const filterBar = (
    <FilterBar filters={filters} options={options.data} onChange={changeFilters} loading={loading} onRefresh={() => setTick(t => t + 1)}
               lastSearch={lastSearch} auto={auto} onAuto={setAuto} />
  );
  // No 'FIVE_EYES' line under the title any more (2026-12-04). The screens without a filter row (단말 탐지, the ticket screens)
  // had their last search and the 60 s switch on that line; they get the same refresh group at the right of their title row.
  // The ticket screens search nothing: their time is when the ticket store was last read (마지막 조회).
  const refreshOnly = (
    <RefreshGroup lastSearch={storeRoute ? storeAt : lastSearch} loading={storeRoute ? ticketStats.loading : loading} onRefresh={() => setTick(t => t + 1)}
                  auto={auto} onAuto={setAuto} label={storeRoute ? '마지막 조회' : '마지막 검색'} waiting={storeRoute ? '조회 중' : '검색 중'} />
  );
  const note = screenNote(pathname);
  const mainEl = useRef(null);
  useLayoutEffect(() => (routeMotion.phase === 'enter' && mainEl.current ? watchReveal(mainEl.current) : undefined), [routeMotion.run, routeMotion.phase]);
  const linkQuery = withQuery('', filterParams(filters));
  const Page = escalationRoute ? EscalationsPage : aiCandidatesRoute ? AiCandidatesPage : ticketRoute ? (ticketRoute[1] ? TicketDetailPage : TicketsPage) : PAGES[pathname];

  const context = useMemo(() => ({auth, tick, ticketTick, ticketStats, ticketsChanged, showToast, query, filters, report, options: options.data, eventParams, search: linkQuery, rawSearch: search, changeFilters, changeEventParams, eventsHref}), [auth, tick, ticketTick, ticketStats, ticketsChanged, showToast, query, filters, report, options.data, eventParams, linkQuery, search, pathname]);

  return (
    <ConsoleContext.Provider value={context}>
      <div className="console" data-nav={navPin.pinned && navPin.canPin ? 'pinned' : undefined}>
        <Sidebar pathname={pathname} query={linkQuery} openTickets={ticketStats.data?.open_total} escalationsWaiting={ticketStats.data?.escalations_waiting} aiMenu={Boolean(mlMeta)} pin={navPin} onDailyReport={openDaily} dailyRef={dailyButton} siem={siem} />
        <TopBar pathname={pathname} query={linkQuery} siem={siem} username={username} onLogout={onLogout} aiMenu={Boolean(mlMeta)} />
        <main ref={mainEl} data-route-motion={routeMotion.phase} data-route-lead={routeMotion.lead ? '' : undefined}>
          <div className="console-head">
            <div className="title-row">
              <div>
                <h1 key={routeKey} aria-label={titleLetters ? title : undefined} style={titleLetters ? {'--n': titleLetters.length} : undefined}>
                  {titleLetters ? titleLetters.map((letter, i) => <span key={i} aria-hidden="true" style={{'--c': i}}>{letter}</span>) : title}
                </h1>
              </div>
              {hasFilterBar ? filterBar : refreshOnly}
            </div>
            {note && <p className="screen-note">{note}</p>}
          </div>
          {mode === 'demo' && <div className="warning">데모 데이터입니다. 실제 환경과 연결되지 않았습니다.</div>}
          {failure && <div className="error" role="alert"><AlertTriangle size={17} />{failure} · 일부 데이터를 확인할 수 없습니다.</div>}
          {options.error && <div className="warning">필터 목록을 불러오지 못했습니다: {options.error}</div>}
          {missing.length > 0 && <div className="warning">선택 기간에 결과가 없는 인덱스: {missing.join(', ')}. 수집 상태 또는 계정 접근 권한을 확인하세요.</div>}
          <ErrorBoundary key={pathname}>
            <Suspense fallback={<p className="empty">화면을 불러오는 중…</p>}>
              {Page ? <Page onDetail={openDetail} ticketId={ticketRoute?.[1]} /> : <p className="empty">없는 화면입니다.</p>}
            </Suspense>
          </ErrorBoundary>
          <footer>FIVE_EYES / SECURITY OPERATIONS <span>pfSense · Suricata · Apache · CrowdStrike Falcon</span></footer>
        </main>
        {toast && <div className={'toast ' + toast.tone} role="status">{toast.text}</div>}
        {dailyOpen && (
          <Suspense fallback={null}>
            <DailyReportDialog draft={dailyDraft} onDraft={setDailyDraft} onClose={closeDaily} />
          </Suspense>
        )}
        {detail && (
          // The detail sits outside the page's boundary: an error in it shows one line with a close button, not a black app.
          <AlertBoundary key={detail.row?.event_key || detail.row?._time} className="alert-error-modal" onClose={closeDetail}>
          <DetailModal
            detail={detail.row} isCross={detail.isCross} evidence={detail.evidence} onClose={closeDetail}
            onSameSource={src => { closeDetail(); go(EVENTS_PATH, {...filters, src}); }}
            onSameSid={row => { closeDetail(); go(EVENTS_PATH, filters, {source: 'fiveeyes_ids', q: sidTerm(row)}); }}
          />
          </AlertBoundary>
        )}
      </div>
    </ConsoleContext.Provider>
  );
}
