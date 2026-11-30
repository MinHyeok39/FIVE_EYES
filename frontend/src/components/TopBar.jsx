import {Globe, LogOut} from 'lucide-react';
import logo from '../assets/fiveeyes-64.png';
import {AlertBell} from './AlertCenter';
import Link from './Link';
import {num} from '../lib/format';
import {leaveThen} from '../lib/routeLeave';
import {navigate} from '../lib/router';
import {CONSOLE_STATUS} from '../lib/status';
import {useMenuIndicator} from '../lib/useMenuIndicator';

const TICKETS_PATH = '/console/tickets';
const ESCALATIONS_PATH = '/console/escalations';

export const MENU = [
  ['/console', 'Dashboard', '위협 관제 대시보드'],
  ['/console/attackers', '공격자', '공격자'],
  ['/console/detections', '탐지', '탐지'],
  ['/console/firewall', '방화벽', '방화벽'],
  ['/console/web', '웹', '웹'],
  ['/console/events', '이벤트', '이벤트 탐색'],
  ['/console/mdr', '단말 탐지(MDR)', '단말 탐지(MDR)'],
  [TICKETS_PATH, '티켓', '관제 티켓'],
  [ESCALATIONS_PATH, 'CERT 이관', 'CERT 이관 현황'],  // P6-8: 티켓 화면에서 분리한 별도 메뉴
];
// AI 위험도 2단계: AI 후보 메뉴는 설정(ml.enabled)이 켜져 있을 때만 끝에 붙는다. 꺼져 있으면 메뉴는 그대로다.
export const AI_MENU = ['/console/ai-candidates', 'AI 후보', 'AI 후보'];

const isCurrent = (pathname, path) => pathname === path || (path === TICKETS_PATH && pathname.startsWith(path + '/'));
/** The menu item a console address belongs to (a ticket's detail belongs to 티켓); null when it has none. */
export const menuKey = (pathname, menu = MENU) => menu.find(([path]) => isCurrent(pathname, path))?.[0] ?? null;

export default function TopBar({pathname, query, status, username, onLogout, openTickets, escalationsWaiting, aiMenu}) {
  const menu = aiMenu ? [...MENU, AI_MENU] : MENU;
  const currentKey = menuKey(pathname, menu);
  const mark = useMenuIndicator(currentKey, menu.length);
  // A plain click on another menu item fades the old screen out first (lib/routeLeave). Anything else is the Link's own.
  const leave = (e, path) => {
    if (path === currentKey || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    leaveThen(() => navigate(path + query));
  };
  const [label, tone] = CONSOLE_STATUS[status];
  const initials = username.slice(0, 2).toUpperCase();
  const badgeOf = path => {
    if (path === TICKETS_PATH && openTickets > 0) return {n: openTickets, title: `열린 티켓 ${num(openTickets)}건`};
    if (path === ESCALATIONS_PATH && escalationsWaiting > 0) return {n: escalationsWaiting, title: `회신 대기 ${num(escalationsWaiting)}건`};
    return null;
  };
  return (
    <header className="topbar">
      {/* The team logo, scaled down from the original only (assets/). The name next to it is the text, so the image has none. */}
      <div className="brand"><span className="brand-mark"><img src={logo} alt="" width="28" height="28" /></span><b>FIVE_EYES</b></div>
      <nav aria-label="관제 메뉴" ref={mark.nav}>
        {menu.map(([path, label]) => {
          const current = isCurrent(pathname, path);
          const badge = badgeOf(path);
          return (
            <Link key={path} to={path + query} aria-current={current ? 'page' : undefined} onClick={e => leave(e, path)}>
              {label}
              {badge && <span className="menu-count mono" title={badge.title}>{num(badge.n)}</span>}
            </Link>
          );
        })}
        <span className="menu-indicator" ref={mark.bar} aria-hidden="true" />
      </nav>
      <div className="topbar-right">
        <Link className="world-link" to={'/intro' + query}><Globe size={15} strokeWidth={1.5} />World view</Link>
        <span className={'status ' + tone}><i />{label}</span>
        <AlertBell />
        <span className="divider" />
        <span className="user"><span className="avatar">{initials}</span>{username}</span>
        <button className="icon-button" aria-label="로그아웃" title="로그아웃" onClick={onLogout}><LogOut size={15} strokeWidth={1.5} /></button>
      </div>
    </header>
  );
}
