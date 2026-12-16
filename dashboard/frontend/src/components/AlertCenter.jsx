import {Component, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState} from 'react';
import {Bell, X} from 'lucide-react';
import {api} from '../api';
import {navigate} from '../lib/router';
import {EMPTY, ALERT_MARK, POLL_MS, TOAST_MS, alertHref, failed, listItems, mergeAlerts, oneLine, recentItems, statusLine, toastGroups, unreadCount, visibleToasts} from '../lib/alerts';
import {alertBody} from '../lib/alertBody';

const noop = () => {};
// Outside AlertCenter (a component rendered on its own, as in a test) the bell and the list are simply empty.
const CONTROL = {markRead: noop, open: noop, setQuiet: noop};
const AlertContext = createContext({state: EMPTY, items: [], unread: 0, status: statusLine(EMPTY), line: '', ...CONTROL});
// The actions alone, which never change: a component that only acts (the intro page itself) is not redrawn by each poll.
const AlertControl = createContext(CONTROL);
export const useAlerts = () => useContext(AlertContext);
export const useAlertControl = () => useContext(AlertControl);

export const ALERT_ERROR = '경보 표시 오류';

/**
 * Alert parts fail alone (13:1x check: one render error turned the whole app black): an error inside shows one line,
 * "경보 표시 오류", and the rest of the screen keeps working. onClose adds a close button (the event detail, the toasts).
 */
export class AlertBoundary extends Component {
  state = {failed: false};

  static getDerivedStateFromError() {
    return {failed: true};
  }

  render() {
    if (!this.state.failed) return this.props.children;
    const {className, onClose} = this.props;
    return (
      <p className={'alert-error' + (className ? ' ' + className : '')} role="alert">
        {ALERT_ERROR}
        {onClose && <button type="button" onClick={onClose}>닫기</button>}
      </p>
    );
  }
}

/**
 * Real-time alerts for every signed-in screen (P7-1 stage 4): asks /api/alerts every 10 s while the tab is visible and at
 * once when it comes back, keeps the list in memory, shows toasts (one per poll round and source; Critical stays until
 * closed, the rest leave after 10 s; no sound) and gives the intro and the console the list, the unread count and the
 * status line through useAlerts().
 */
export default function AlertCenter({auth, pathname, children}) {
  const [state, setState] = useState(EMPTY), [readSeq, setReadSeq] = useState(0), [toasts, setToasts] = useState([]);
  // Presenting on the intro (panels hidden): toasts are kept but not shown, and their 10 s timers wait (13:1x check).
  const [quiet, setQuiet] = useState(false);
  const current = useRef(EMPTY);

  useEffect(() => {
    let stopped = false, timer = null, busy = false;
    const schedule = () => { if (!stopped) timer = setTimeout(poll, POLL_MS); };
    const keep = next => {
      if (current.current.loaded && !next.loaded) setReadSeq(0); // the backend restarted: its seq starts again
      current.current = next;
      setState(next);
    };
    async function poll() {
      clearTimeout(timer);
      if (busy) return;
      if (document.hidden) return schedule();
      busy = true;
      try {
        const answer = await api(`/api/alerts?since=${current.current.seq}`, auth);
        if (stopped) return;
        const {state: next, fresh} = mergeAlerts(current.current, answer);
        keep(next);
        const groups = toastGroups(fresh);
        if (groups.length) setToasts(t => [...t, ...groups.map(g => ({...g, key: `${g.id}|${Date.now()}`}))]);
      } catch (e) {
        if (!stopped) keep(failed(current.current, e.message));
      } finally {
        busy = false;
      }
      schedule();
    }
    const visible = () => { if (!document.hidden) poll(); };
    poll();
    document.addEventListener('visibilitychange', visible);
    return () => { stopped = true; clearTimeout(timer); document.removeEventListener('visibilitychange', visible); };
  }, [auth]);

  // High toasts leave after 10 s on screen; a Critical one waits for the close button.
  useEffect(() => {
    if (quiet) return undefined;
    const timers = toasts.filter(t => !t.critical).map(t => setTimeout(() => setToasts(list => list.filter(x => x.key !== t.key)), TOAST_MS));
    return () => timers.forEach(clearTimeout);
  }, [toasts, quiet]);

  const markRead = useCallback(() => setReadSeq(s => Math.max(s, current.current.seq)), []);
  const open = useCallback(alert => navigate(alertHref(alert, window.location.search)), []);
  const control = useMemo(() => ({markRead, open, setQuiet}), [markRead, open]);
  const value = useMemo(() => ({
    state, items: listItems(state), unread: unreadCount(state.alerts, readSeq), status: statusLine(state), line: oneLine(state), ...control,
  }), [state, readSeq, control]);

  const close = key => setToasts(list => list.filter(t => t.key !== key));
  const {shown, hidden} = visibleToasts(toasts, quiet);
  return (
    <AlertControl.Provider value={control}>
    <AlertContext.Provider value={value}>
      {children}
      {shown.length > 0 && (
        <div className={'alert-toasts' + (pathname === '/intro' ? ' on-intro' : '') + (pathname.startsWith('/console') ? ' on-console' : '')} role="region" aria-label={ALERT_MARK + ' 알림'}>
          <AlertBoundary onClose={() => setToasts([])}>
          {shown.map(t => (
            <div key={t.key} className={'alert-toast' + (t.critical ? ' critical' : '')} role={t.critical ? 'alert' : 'status'}>
              <button type="button" className="alert-toast-main" onClick={() => { close(t.key); open(t.alerts[0]); }} title="이벤트 상세 열기">
                <span className="alert-toast-head">{ALERT_MARK} · {t.src_label} {t.src} · 경보 {t.alerts.length}종 {t.events.toLocaleString()}건</span>
                {alertBody(t.alerts[0], {compact: true})}
              </button>
              <button type="button" className="alert-toast-close" aria-label="알림 닫기" title="닫기" onClick={() => close(t.key)}><X size={14} /></button>
            </div>
          ))}
          {hidden > 0 && (
            <div className="alert-toast more" role="status">
              외 {hidden}건 <button type="button" onClick={() => setToasts(list => list.slice(-shown.length))}>뒤에 쌓인 알림 닫기</button>
            </div>
          )}
          </AlertBoundary>
        </div>
      )}
    </AlertContext.Provider>
    </AlertControl.Provider>
  );
}

/**
 * The alert list with its status line: the intro's "최근 경보" panel and the console's bell menu. onPick runs before an
 * alert opens (the bell closes its menu, so the menu does not stay open behind the detail). windowSeconds: the intro shows
 * the last hour only (the list is redrawn by each 10 s poll, so old lines leave on their own); the bell shows all 200.
 */
export function AlertList({compact = false, onPick, windowSeconds, emptyText = '최근 경보 없음'}) {
  const {items: all, status, open} = useAlerts();
  const items = windowSeconds ? recentItems(all, Date.now() / 1000, windowSeconds) : all;
  return (
    <div className={'alert-list' + (compact ? ' compact' : '')}>
      <p className={'alert-status ' + status.tone} role={status.tone === 'failed' ? 'alert' : undefined}>{status.text}</p>
      {items.length ? (
        <ul>
          {items.map(item => item.gap
            ? <li key={item.id} className={'alert-gap ' + item.kind}>{item.text}</li>
            : <li key={item.id}><button type="button" className={'alert-item sev-' + (item.severity || '').toLowerCase()} onClick={() => { onPick?.(); open(item); }} title="이벤트 상세 열기">{alertBody(item, {compact})}</button></li>)}
        </ul>
      ) : <p className="alert-empty">{emptyText}</p>}
    </div>
  );
}

/** The console header's bell: unread count, and the list on click. Opening it marks the alerts read. */
export function AlertBell() {
  const {unread, markRead} = useAlerts();
  const [show, setShow] = useState(false);
  const box = useRef(null);
  useEffect(() => {
    if (!show) return;
    markRead();
    const outside = e => { if (!box.current?.contains(e.target)) setShow(false); };
    const escape = e => { if (e.key === 'Escape') setShow(false); };
    document.addEventListener('mousedown', outside);
    document.addEventListener('keydown', escape);
    return () => { document.removeEventListener('mousedown', outside); document.removeEventListener('keydown', escape); };
  }, [show, unread, markRead]);
  return (
    <div className="alert-bell" ref={box}>
      <button type="button" className="icon-button" aria-expanded={show} aria-label={`실제 경보${unread ? ` · 안 읽음 ${unread}건` : ''}`} title={ALERT_MARK} onClick={() => setShow(v => !v)}>
        <Bell size={15} strokeWidth={1.5} />
        {unread > 0 && <span className="bell-count mono">{unread > 99 ? '99+' : unread}</span>}
      </button>
      {show && <div className="alert-menu" role="dialog" aria-label={ALERT_MARK + ' 목록'}><AlertBoundary><AlertList onPick={() => setShow(false)} /></AlertBoundary></div>}
    </div>
  );
}
