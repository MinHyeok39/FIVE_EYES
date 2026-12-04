import {useCallback, useRef, useState} from 'react';
import {Globe, LogOut} from 'lucide-react';
import {AlertBell} from './AlertCenter';
import Link from './Link';
import {AI_MENU, MENU, crumbsOf} from '../lib/menu';
import {useDismiss} from '../lib/useDismiss';

/** 계정 메뉴(2026-12-04): 'AN analyst ▾'를 누르면 열리고, 로그아웃은 그 안에 있다. 바깥을 누르거나 Esc로 닫힌다. */
export function AccountMenu({username, onLogout}) {
  const [open, setOpen] = useState(false);
  const box = useRef(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(open, close, box);
  const initials = username.slice(0, 2).toUpperCase();
  return (
    <div className="pop-anchor account" ref={box}>
      <button type="button" className="user" aria-expanded={open} aria-haspopup="menu" title="계정" onClick={() => setOpen(o => !o)}>
        <span className="avatar">{initials}</span>{username} ▾
      </button>
      {open && (
        <div className="pop account-menu" role="menu" aria-label="계정">
          <button type="button" role="menuitem" onClick={() => { setOpen(false); onLogout(); }}><LogOut size={15} strokeWidth={1.5} aria-hidden="true" />로그아웃</button>
        </div>
      )}
    </div>
  );
}

/**
 * The bar above the page (UI stage 2): on the left where the screen is in the menu (group › screen), on the right the
 * tools it always had. The menu itself is the sidebar (components/Sidebar). The header is the whole 64px band that
 * stays at the top, so the title row under it keeps its place; the rounded bar sits inside it.
 * `center` — the Dashboard only (2026-12-03) — is the screen's filter block: the bar then carries the filters and the
 * refresh group between the path and the tools, and the screen has no title row of its own (`title` is kept for a screen
 * reader). What the filters open lies over the page under its button (styles/shell.css).
 * The SIEM badge is no longer here and logging out is in the account menu (2026-12-04).
 */
export default function TopBar({pathname, query, username, onLogout, aiMenu, center = null, title = ''}) {
  const crumbs = crumbsOf(pathname, aiMenu ? [...MENU, AI_MENU] : MENU);
  return (
    <header className={center ? 'topbar topbar-merged' : 'topbar'}>
      <div className="topbar-bar">
        <p className="crumbs">{crumbs && <><span>{crumbs.group}</span><i aria-hidden="true">›</i><b>{crumbs.label}</b></>}</p>
        {center && <h1 className="sr-only">{title}</h1>}
        {center}
        <div className="topbar-right">
          <Link className="world-link" to={'/intro' + query}><Globe size={15} strokeWidth={1.5} />World view</Link>
          <AlertBell />
          <span className="divider" />
          <AccountMenu username={username} onLogout={onLogout} />
        </div>
      </div>
    </header>
  );
}
