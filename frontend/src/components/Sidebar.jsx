import {AppWindow, ArrowUpRight, Bird, Bot, BrickWall, Crosshair, FileText, LayoutDashboard, MonitorSmartphone, Network, Pin, Router, ScrollText, Search, Send, ShieldAlert, Ticket} from 'lucide-react';
import logo from '../assets/fiveeyes-64.png';
import Link from './Link';
import {EXTERNAL} from '../lib/externalConfig';
import {EXTERNAL_GROUP, NEW_TAB_NOTE, sidebarTools} from '../lib/externalTools';
import {num} from '../lib/format';
import {SIEM_LINE, siemTip} from '../lib/status';
import {AI_MENU, DAILY_REPORT, ESCALATIONS_PATH, MENU, TICKETS_PATH, isCurrent, menuGroups, menuKey, navMode} from '../lib/menu';
import {leaveThen} from '../lib/routeLeave';
import {navigate} from '../lib/router';
import {useMenuIndicator} from '../lib/useMenuIndicator';
import {useNavOpen} from '../lib/useNav';

const ICONS = {
  '/console': LayoutDashboard,
  '/console/attackers': Crosshair,
  '/console/detections': ShieldAlert,
  '/console/firewall': BrickWall,
  '/console/web': AppWindow,
  '/console/events': ScrollText,
  '/console/mdr': MonitorSmartphone,
  [TICKETS_PATH]: Ticket,
  [ESCALATIONS_PATH]: Send,
  [AI_MENU[0]]: Bot,
};
const EXTERNAL_ICONS = {splunk: Search, fw1: Router, fw2: Network, falcon: Bird};

/**
 * The console's menu, at the left edge (UI stage 2). Folded it shows the icons in their groups; a count shows as a dot.
 * The pointer resting on it, keyboard focus or a press on the logo opens it with the names, the group titles and the
 * counts, and the page makes room; the pin (wide windows only) keeps it open (lib/menu, lib/useNav).
 * The names are in the page either way, so the links read the same folded or open.
 * `pin` is the layout's {pinned, canPin, toggle}.
 * Under the menu, the outside tools that have an address (lib/externalTools): plain links that open in a new tab, an
 * icon with a small arrow in the rail and the name beside it when open. They are not part of the menu: no selection
 * mark, no count. `external` is the build's addresses; a test hands in its own.
 * 일일 보고서 (lib/menu DAILY_REPORT) is a button at the foot of its group: it opens the report window on any screen
 * (`onDailyReport`; `dailyRef` lets the layout give the focus back when the window closes). It is not a screen, so it
 * is never the chosen item. Without `onDailyReport` it is not drawn.
 * `siem` ({status, checkedAt}, from the layout) is the SIEM line at the foot (2026-12-04, lib/status SIEM_LINE): the words when
 * the names show, the dot alone in the rail, the state and the time it was last decided in its tooltip.
 * The pin (2026-12-04) is a small icon button at the right of the logo row, shown only while the sidebar is open (and, as
 * before, only in a window wide enough to pin): teal when pinned, grey when not; its name is its tooltip. What pinning does
 * and where it is kept are as they were (lib/useNav).
 */
export default function Sidebar({pathname, query, openTickets, escalationsWaiting, aiMenu, pin, external = EXTERNAL, onDailyReport, dailyRef, siem}) {
  const tools = sidebarTools(external);
  const [siemWords, siemTone] = SIEM_LINE[siem?.status] || SIEM_LINE.connecting;
  const menu = aiMenu ? [...MENU, AI_MENU] : MENU;
  const currentKey = menuKey(pathname, menu);
  const mark = useMenuIndicator(currentKey, menu.length);
  const nav = useNavOpen(pathname);
  const pinned = Boolean(pin?.pinned && pin?.canPin);
  const mode = navMode({pinned: pin?.pinned, canPin: pin?.canPin, open: nav.open});
  const expanded = mode !== 'rail';
  const pinTip = pinned ? '고정 해제' : '펼친 채 고정';
  // A plain click on another menu item fades the old screen out first (lib/routeLeave). Anything else is the Link's own.
  const leave = (e, path) => {
    if (path === currentKey || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    leaveThen(() => navigate(path + query));
  };
  const badgeOf = path => {
    if (path === TICKETS_PATH && openTickets > 0) return {n: openTickets, title: `열린 티켓 ${num(openTickets)}건`};
    if (path === ESCALATIONS_PATH && escalationsWaiting > 0) return {n: escalationsWaiting, title: `회신 대기 ${num(escalationsWaiting)}건`};
    return null;
  };
  return (
    <aside className="sidebar" data-nav={mode} ref={nav.root} {...nav.handlers}>
      {/* The team logo, scaled down from the original only (assets/). Pressing it opens and folds the menu where there is no pointer to rest. */}
      <div className="sidebar-head">
        <button type="button" className="sidebar-brand" aria-expanded={expanded} aria-controls="sidebar-menu" aria-label={expanded ? '메뉴 접기' : '메뉴 펼치기'}
                onClick={pinned ? undefined : nav.toggle}>
          <img src={logo} alt="" width="28" height="28" />
          <b className="nav-more" aria-hidden="true">FIVE_EYES</b>
        </button>
        <button type="button" className="nav-pin" aria-pressed={pinned} aria-label={pinTip} title={pinTip} onClick={pin?.toggle}>
          <Pin size={15} strokeWidth={1.5} aria-hidden="true" />
        </button>
      </div>
      <nav id="sidebar-menu" aria-label="관제 메뉴" ref={mark.nav}>
        {menuGroups(menu).map(group => (
          <div className="nav-group" role="group" aria-label={group.title} key={group.title}>
            <span className="nav-group-title" aria-hidden="true"><span className="nav-more">{group.title}</span></span>
            {group.items.map(([path, label]) => {
              const Icon = ICONS[path];
              const badge = badgeOf(path);
              return (
                <Link key={path} className="nav-item" to={path + query} aria-current={isCurrent(pathname, path) ? 'page' : undefined} onClick={e => leave(e, path)}>
                  <Icon size={18} strokeWidth={1.5} aria-hidden="true" />
                  <span className="nav-label nav-more">{label}</span>
                  {badge && <span className="menu-count mono nav-more" title={badge.title}>{num(badge.n)}</span>}
                  {badge && <i className="nav-dot" aria-hidden="true" />}
                </Link>
              );
            })}
            {group.title === DAILY_REPORT.group && onDailyReport && (
              <button type="button" className="nav-item nav-action" aria-haspopup="dialog" title={DAILY_REPORT.label} ref={dailyRef} onClick={onDailyReport}>
                <FileText size={18} strokeWidth={1.5} aria-hidden="true" />
                <span className="nav-label nav-more">{DAILY_REPORT.label}</span>
              </button>
            )}
          </div>
        ))}
        <span className="menu-indicator" ref={mark.bar} aria-hidden="true" />
      </nav>
      {tools.length > 0 && (
        <div className="nav-external" role="group" aria-label={EXTERNAL_GROUP}>
          <span className="nav-group-title" aria-hidden="true"><span className="nav-more">{EXTERNAL_GROUP}</span></span>
          {tools.map(({key, label, href}) => {
            const Icon = EXTERNAL_ICONS[key];
            return (
              <a key={key} className="nav-item nav-ext" href={href} target="_blank" rel="noopener noreferrer" title={`${label} · ${NEW_TAB_NOTE}`}>
                <Icon size={18} strokeWidth={1.5} aria-hidden="true" />
                <span className="nav-label nav-more">{label}</span>
                <ArrowUpRight className="nav-ext-mark" size={12} strokeWidth={1.5} aria-hidden="true" />
                <span className="sr-only"> ({NEW_TAB_NOTE})</span>
              </a>
            );
          })}
        </div>
      )}
      {siem && (
        // SIEM 연결 상태(2026-12-04): '펼친 채 고정' 바로 위 한 줄. 접힌 사이드바에서는 점만, 툴팁에 상태와 마지막 확인 시각.
        <p className={'nav-siem ' + siemTone} title={siemTip(siem.status, siem.checkedAt)} role={siemTone === 'failed' ? 'alert' : undefined}>
          <i className="nav-siem-dot" aria-hidden="true" />
          <span className="nav-more">{siemWords}</span>
        </p>
      )}
    </aside>
  );
}
