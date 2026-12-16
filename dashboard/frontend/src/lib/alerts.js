/**
 * Real-time alerts in the browser (P7-1 stage 4). The page asks the backend's memory every 10 s (/api/alerts?since=);
 * the browser never reaches Splunk. Pure functions here, so a test holds the rules; AlertCenter keeps the state.
 * Real alerts never draw lines on the attack map (decision E-3): nothing here feeds the map.
 */
import {apiParams, filterParams, parseFilters} from './filters.js';

export const POLL_MS = 10000;
export const KEEP = 200;
export const MAX_TOASTS = 4; // directive: 3 to 5 on screen at once, the rest folded into "외 N건"
export const TOAST_MS = 10000; // High toasts leave by themselves; Critical stays until closed
export const REQUEST_CHARS = 200;
export const ALERT_MARK = '실제 경보'; // no "LAB" on screen (11-06 rule); still tells real alerts from the simulated map
export const SEVERITY_ORDER = {Critical: 0, High: 1};

export const EMPTY = Object.freeze({seq: 0, alerts: [], gaps: [], status: null, mode: null, loaded: false, error: ''});

/**
 * One /api/alerts answer merged into the state. Alerts are kept by id (a later update replaces the earlier one), the 200
 * most recently updated stay. fresh: alerts seen for the first time that may raise a toast. The very first answer and a
 * backend restart (its seq went back) only fill the list: those alerts are not news.
 */
export function mergeAlerts(state, answer) {
  const restarted = state.loaded && (answer.seq || 0) < state.seq;
  const base = restarted ? EMPTY : state;
  const byId = new Map(base.alerts.map(a => [a.id, a]));
  const fresh = [];
  for (const alert of answer.alerts || []) {
    if (!byId.has(alert.id)) fresh.push(alert);
    byId.set(alert.id, alert);
  }
  const alerts = [...byId.values()].sort((a, b) => b.seq - a.seq).slice(0, KEEP);
  const known = new Set(base.gaps.map(g => g.seq));
  const gaps = [...base.gaps, ...(answer.status?.gaps || []).filter(g => !known.has(g.seq))].slice(-20);
  // After a restart the next question starts again from 0, and that answer only fills the list.
  const next = {seq: restarted ? 0 : answer.seq || 0, alerts, gaps, status: answer.status || null, mode: answer.mode || null, loaded: !restarted, error: ''};
  return {state: next, fresh: base.loaded ? fresh.filter(a => a.toast) : []};
}

export const failed = (state, message) => ({...state, error: message || '응답 없음'});

/** One toast per poll round and source (11-12 decision), the most severe alert first inside it. */
export function toastGroups(fresh) {
  const groups = new Map();
  for (const alert of fresh) {
    const key = `${alert.round}|${alert.src}`;
    const group = groups.get(key) || {id: key, round: alert.round, src: alert.src, src_label: alert.src_label, alerts: [], events: 0, critical: false};
    group.alerts.push(alert);
    group.events += alert.count;
    group.critical = group.critical || alert.severity === 'Critical';
    groups.set(key, group);
  }
  return [...groups.values()].map(g => ({...g, alerts: [...g.alerts].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) || b.count - a.count)}));
}

/**
 * The toasts on screen (newest first, at most MAX_TOASTS) and how many wait behind "외 N건". quiet (presenting on the
 * intro): none shown, none closed; they come back when the panels do.
 */
export function visibleToasts(toasts, quiet = false) {
  if (quiet) return {shown: [], hidden: 0, waiting: toasts.length};
  const newest = [...toasts].reverse();
  return {shown: newest.slice(0, MAX_TOASTS), hidden: Math.max(0, newest.length - MAX_TOASTS), waiting: 0};
}

export const unreadCount = (alerts, readSeq) => alerts.filter(a => a.created_seq > readSeq).length;

/** The list: newest event first, with the poller's pause and failure stretches as their own lines. */
export function listItems(state) {
  const items = state.alerts.map(a => ({...a, at: a.time}));
  const gaps = state.gaps.map(g => ({id: 'gap-' + g.seq, gap: true, at: g.end, text: g.text, kind: g.kind}));
  return [...items, ...gaps].sort((a, b) => b.at - a.at);
}

/** The intro list keeps the last hour only (11-12 decision): older alerts and pause lines drop out by themselves. */
export const INTRO_WINDOW_SECONDS = 3600;
export const recentItems = (items, nowSeconds, seconds = INTRO_WINDOW_SECONDS) => items.filter(item => item.at >= nowSeconds - seconds);

export function statusLine(state) {
  if (state.error) return {tone: 'failed', text: `경보 조회 실패 (${state.error})`};
  const s = state.status;
  if (!s) return {tone: '', text: '경보 조회 준비 중'};
  if (s.state === 'failed') return {tone: 'failed', text: s.text || '경보 조회 실패'};
  if (s.state === 'demo') return {tone: 'demo', text: s.text};
  return {tone: s.truncated ? 'warn' : '', text: s.text || s.delay_note};
}

const clockOf = t => new Date(Number(t) * 1000).toLocaleTimeString('en-GB', {timeZone: 'Asia/Seoul', hour12: false});

/** Event time in KST seconds; a grouped alert shows its first to last. */
export function alertTime(a) {
  const first = clockOf(a.first_seen), last = clockOf(a.last_seen);
  return a.count > 1 && first !== last ? `${first}~${last}` : last;
}

export const endpoint = (ip, port) => (ip ? ip + (port ? ':' + port : '') : '—');
export const sourceText = a => `${endpoint(a.src, a.src_port)}${a.many_ports ? ' (포트 여러 개)' : ''} ${a.src_label || ''}`.trim();
/** The range an alert link opened on the event screen, or null. */
export function alertRange(search) {
  const p = new URLSearchParams(search);
  const [from, to, src] = ALERT_RANGE_KEYS.map(k => p.get(k) || '');
  return /^\d+$/.test(from) && /^\d+$/.test(to) && Number(from) < Number(to) ? {earliest: from, latest: to, src} : null;
}

/** The event list's API query in that range: the console filters with the alert's minutes and source in their place. */
export function alertRangeQuery(filters, range) {
  return apiParams({...filters, custom: true, earliest: range.earliest, latest: range.latest, src: range.src || filters.src}).toString();
}

/** The event screen's address without the alert range (the 해제 button): console filters, source and search term stay. */
export function withoutAlertRange(search) {
  const p = new URLSearchParams(search);
  [...ALERT_RANGE_KEYS, 'alert', 'offset'].forEach(k => p.delete(k));
  const text = p.toString();
  return '/console/events' + (text ? '?' + text : '');
}

export const targetText = a => `${endpoint(a.dest_ip, a.dest_port)} ${a.dest_label || ''}`.trim();
export const actionText = a => (a.actions || []).map(x => `${x.label} ×${x.count}`).join(' · ') || '—';
export const nameText = a => `(${a.sid_label}) ${a.signature || '시그니처 없음'}`;
export const clip = (text, n = REQUEST_CHARS) => (text && text.length > n ? text.slice(0, n) + '…' : text || '');

/**
 * The console's event list for this alert (same source, same SID, its minutes), opening its detail (?alert=).
 * P7-2 decision 2: the alert's minutes and source go in event-screen keys (alert_from, alert_to, alert_src), never in the
 * console's filter keys (earliest, latest, src). search: the page's query when the alert is clicked; its console filters
 * stay as they were, so the other menus keep the period and source chosen before the click.
 */
export const ALERT_RANGE_KEYS = ['alert_from', 'alert_to', 'alert_src'];
export function alertHref(a, search = '') {
  const p = filterParams(parseFilters(search));
  p.set('alert_from', String(Math.floor(a.first_seen)));
  p.set('alert_to', String(Math.floor(a.last_seen) + 1));
  p.set('alert_src', a.src);
  p.set('source', 'fiveeyes_ids');
  if (a.gid && a.sid) p.set('q', `[${a.gid}:${a.sid}:`);
  p.set('alert', a.id);
  return '/console/events?' + p.toString();
}

/** One line for the presenting state (panels hidden). */
export function oneLine(state) {
  const latest = listItems(state).find(item => !item.gap);
  if (!latest) return statusLine(state).text;
  return `${ALERT_MARK} · ${alertTime(latest)} ${nameText(latest)}${latest.count > 1 ? ' ×' + latest.count : ''} · ${endpoint(latest.src, latest.src_port)} → ${endpoint(latest.dest_ip, latest.dest_port)}`;
}

/**
 * The detail props for an alert's event (ConsoleLayout, ?alert=). isCross is DetailModal's optional *function* (it calls
 * isCross?.(row)); false is not callable and stopped the whole app (13:1x check), so it is left out.
 */
export const alertDetail = row => ({row, isCross: undefined, evidence: false});

/** Unread is counted against what the user saw: the intro list counts as seen while it is open on a visible page. */
export const introSeesList = ({open, pageHidden}) => Boolean(open && !pageHidden);
