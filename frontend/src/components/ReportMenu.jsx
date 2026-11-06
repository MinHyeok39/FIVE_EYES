import {useEffect, useId, useLayoutEffect, useRef, useState} from 'react';
import {Download} from 'lucide-react';
import {apiDownload} from '../api';
import {useConsole} from '../lib/console';
import {REPORT_FORMATS, nextMenuIndex, reportName, reportUrl} from '../lib/tickets';

/** Stays open while the file is made, so "생성 중…" and a failure have somewhere to appear. Closes on success. */
export default function ReportMenu({ticketId, onDownloaded, label = '이관 보고서', floating = false}) {
  const {auth} = useConsole();
  const [open, setOpen] = useState(false), [up, setUp] = useState(false), [place, setPlace] = useState(null), [busy, setBusy] = useState(''), [error, setError] = useState('');
  const box = useRef(null), toggle = useRef(null), list = useRef(null), id = useId();

  const items = () => [...(list.current?.querySelectorAll('[role=menuitem]') || [])];
  const close = () => { setOpen(false); setError(''); };

  useLayoutEffect(() => {
    if (!open || !list.current) return;
    const at = toggle.current.getBoundingClientRect();
    const opensUp = at.bottom + list.current.offsetHeight + 8 > window.innerHeight;
    setUp(opensUp);
    // Inside a scrolling table a menu placed normally would be cut off, so it is placed against the window.
    if (floating) setPlace({position: 'fixed', right: document.documentElement.clientWidth - at.right, ...(opensUp ? {top: 'auto', bottom: window.innerHeight - at.top + 4} : {top: at.bottom + 4, bottom: 'auto'})});
    items()[0]?.focus({preventScroll: floating});
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const outside = e => { if (!box.current?.contains(e.target)) close(); };
    document.addEventListener('mousedown', outside);
    // A menu placed against the window would stay behind when the page moves.
    if (floating) window.addEventListener('scroll', close, true);
    return () => {
      document.removeEventListener('mousedown', outside);
      window.removeEventListener('scroll', close, true);
    };
  }, [open, floating]);

  async function choose(format) {
    if (busy) return;
    setBusy(format.id);
    setError('');
    try {
      await apiDownload(reportUrl(ticketId, format.id), auth, reportName(ticketId, format.id));
      close();
      toggle.current?.focus();
      onDownloaded?.();
    } catch {
      setError(format.failure);
    } finally {
      setBusy('');
    }
  }

  function onKey(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
      toggle.current?.focus();
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) return setOpen(true);
      const all = items();
      all[nextMenuIndex(all.indexOf(document.activeElement), e.key === 'ArrowDown' ? 1 : -1, all.length)]?.focus();
    }
  }

  return (
    <div className="report-menu" ref={box} onKeyDown={onKey}>
      <button ref={toggle} aria-haspopup="menu" aria-expanded={open} aria-controls={open ? id : undefined} aria-label={`${ticketId} 이관 보고서`} onClick={() => (open ? close() : setOpen(true))}>
        <Download size={14} strokeWidth={1.5} />{label} ▾
      </button>
      {open && (
        <ul ref={list} id={id} role="menu" aria-label="이관 보고서 형식" className={'report-menu-list' + (up ? ' up' : '')} style={place || undefined}>
          {REPORT_FORMATS.map(format => (
            <li key={format.id} role="none">
              <button role="menuitem" tabIndex={-1} disabled={Boolean(busy) && busy !== format.id} aria-busy={busy === format.id} onClick={() => choose(format)}>
                <span aria-hidden="true">{format.icon}</span> {busy === format.id ? '생성 중…' : format.label}
              </button>
            </li>
          ))}
          {error && <li role="none"><p className="report-menu-error" role="alert">{error}</p></li>}
        </ul>
      )}
    </div>
  );
}
