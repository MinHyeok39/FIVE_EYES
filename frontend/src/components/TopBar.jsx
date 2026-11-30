import {Globe, LogOut} from 'lucide-react';
import {AlertBell} from './AlertCenter';
import Link from './Link';
import {AI_MENU, MENU, crumbsOf} from '../lib/menu';
import {CONSOLE_STATUS} from '../lib/status';

/**
 * The bar above the page (UI stage 2): on the left where the screen is in the menu (group › screen), on the right the
 * tools it always had. The menu itself is the sidebar (components/Sidebar). The header is the whole 64px band that
 * stays at the top, so the title row under it keeps its place; the rounded bar sits inside it.
 */
export default function TopBar({pathname, query, status, username, onLogout, aiMenu}) {
  const crumbs = crumbsOf(pathname, aiMenu ? [...MENU, AI_MENU] : MENU);
  const [label, tone] = CONSOLE_STATUS[status];
  const initials = username.slice(0, 2).toUpperCase();
  return (
    <header className="topbar">
      <div className="topbar-bar">
        <p className="crumbs">{crumbs && <><span>{crumbs.group}</span><i aria-hidden="true">›</i><b>{crumbs.label}</b></>}</p>
        <div className="topbar-right">
          <Link className="world-link" to={'/intro' + query}><Globe size={15} strokeWidth={1.5} />World view</Link>
          <span className={'status ' + tone}><i />{label}</span>
          <AlertBell />
          <span className="divider" />
          <span className="user"><span className="avatar">{initials}</span>{username}</span>
          <button className="icon-button" aria-label="로그아웃" title="로그아웃" onClick={onLogout}><LogOut size={15} strokeWidth={1.5} /></button>
        </div>
      </div>
    </header>
  );
}
