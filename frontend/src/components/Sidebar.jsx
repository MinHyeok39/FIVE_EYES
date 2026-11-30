import {AppWindow, Bot, BrickWall, Crosshair, LayoutDashboard, MonitorSmartphone, Pin, PinOff, ScrollText, Send, ShieldAlert, Ticket} from 'lucide-react';
import logo from '../assets/fiveeyes-64.png';
import Link from './Link';
import {num} from '../lib/format';
import {AI_MENU, ESCALATIONS_PATH, MENU, TICKETS_PATH, isCurrent, menuGroups, menuKey, navMode} from '../lib/menu';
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

/**
 * The console's menu, at the left edge (UI stage 2). Folded it shows the icons in their groups; a count shows as a dot.
 * The pointer resting on it, keyboard focus or a press on the logo opens it over the page with the names, the group
 * titles and the counts; the pin (wide windows only) keeps it open and the page makes room (lib/menu, lib/useNav).
 * The names are in the page either way, so the links read the same folded or open.
 * `pin` is the layout's {pinned, canPin, toggle}.
 */
export default function Sidebar({pathname, query, openTickets, escalationsWaiting, aiMenu, pin}) {
  const menu = aiMenu ? [...MENU, AI_MENU] : MENU;
  const currentKey = menuKey(pathname, menu);
  const mark = useMenuIndicator(currentKey, menu.length);
  const nav = useNavOpen(pathname);
  const pinned = Boolean(pin?.pinned && pin?.canPin);
  const mode = navMode({pinned: pin?.pinned, canPin: pin?.canPin, open: nav.open});
  const expanded = mode !== 'rail';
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
      <button type="button" className="sidebar-brand" aria-expanded={expanded} aria-controls="sidebar-menu" aria-label={expanded ? '메뉴 접기' : '메뉴 펼치기'}
              onClick={pinned ? undefined : nav.toggle}>
        <img src={logo} alt="" width="28" height="28" />
        <b className="nav-more" aria-hidden="true">FIVE_EYES</b>
      </button>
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
          </div>
        ))}
        <span className="menu-indicator" ref={mark.bar} aria-hidden="true" />
      </nav>
      <button type="button" className="nav-pin" aria-pressed={pinned} onClick={pin?.toggle}>
        {pinned ? <PinOff size={16} strokeWidth={1.5} aria-hidden="true" /> : <Pin size={16} strokeWidth={1.5} aria-hidden="true" />}
        <span className="nav-more">{pinned ? '고정 해제' : '펼친 채 고정'}</span>
      </button>
    </aside>
  );
}
