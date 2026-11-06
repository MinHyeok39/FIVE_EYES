import {Globe, LogOut, Shield} from 'lucide-react';
import Link from './Link';

const TICKETS_PATH = '/console/tickets';

export const MENU = [
  ['/console', 'Dashboard', '위협 관제 대시보드'],
  ['/console/attackers', '공격자', '공격자'],
  ['/console/detections', '탐지', '탐지'],
  ['/console/firewall', '방화벽', '방화벽'],
  ['/console/web', '웹', '웹'],
  ['/console/events', '이벤트', '이벤트 탐색'],
  [TICKETS_PATH, '티켓', '관제 티켓'],
];

const STATUS = {
  live: ['LIVE · SPLUNK', 'live'],
  demo: ['DEMO · SAMPLE DATA', 'demo'],
  error: ['SPLUNK ERROR', 'failed'],
  input: ['입력값 오류', 'demo'],
  too_many: ['결과 과다 · 기간 축소', 'demo'],
  tickets: ['티켓 저장소', 'live'],
  tickets_error: ['티켓 저장소 오류', 'failed'],
  connecting: ['CONNECTING', ''],
};

export default function TopBar({pathname, query, status, username, onLogout, openTickets}) {
  const [label, tone] = STATUS[status];
  const initials = username.slice(0, 2).toUpperCase();
  return (
    <header className="topbar">
      <div className="brand"><span className="brand-mark"><Shield size={18} strokeWidth={1.5} /></span><b>FIVE_EYES</b></div>
      <nav aria-label="관제 메뉴">
        {MENU.map(([path, label]) => {
          const current = pathname === path || (path === TICKETS_PATH && (pathname.startsWith(path + '/') || pathname === '/console/escalations'));
          return (
            <Link key={path} to={path + query} aria-current={current ? 'page' : undefined}>
              {label}
              {path === TICKETS_PATH && openTickets > 0 && <span className="menu-count mono" title={`열린 티켓 ${openTickets}건`}>{openTickets}</span>}
            </Link>
          );
        })}
      </nav>
      <div className="topbar-right">
        <Link className="world-link" to={'/intro' + query}><Globe size={15} strokeWidth={1.5} />World view</Link>
        <span className={'status ' + tone}><i />{label}</span>
        <span className="divider" />
        <span className="user"><span className="avatar">{initials}</span>{username}</span>
        <button className="icon-button" aria-label="로그아웃" title="로그아웃" onClick={onLogout}><LogOut size={15} strokeWidth={1.5} /></button>
      </div>
    </header>
  );
}
