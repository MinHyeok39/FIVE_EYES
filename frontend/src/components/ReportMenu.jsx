import {useEffect, useId, useLayoutEffect, useRef, useState} from 'react';
import {Download} from 'lucide-react';
import {apiDownload} from '../api';
import {useConsole} from '../lib/console';
import {REPORT_FORMATS, nextMenuIndex, reportName, reportUrl} from '../lib/tickets';

/** Stays open while the file is made, so "생성 중…" and a failure have somewhere to appear. Closes on success. */
export default function ReportMenu({ticketId, onDownloaded}) {
  const {auth} = useConsole();
  const [open, setOpen] = useState(false), [up, setUp] = useState(false), [busy, setBusy] = useState(''), [error, setError] = useState('');
  const box = useRef(null), toggle = useRef(null), list = useRef(null), id = useId();

  const items = () => [...(list.current?.querySelectorAll('[role=menuitem]') || [])];
  const close = () => { setOpen(false); setError(''); };

  useLayoutEffect(() => {
    if (!open || !list.current) return;
    const below = toggle.current.getBoundingClientRect().bottom + list.current.offsetHeight + 8;
    setUp(below > window.innerHeight);
    items()[0]?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const outside = e => { if (!box.current?.contains(e.target)) close(); };
    document.addEventListener('mousedown', outside);
    return () => document.removeEventListener('mousedown', outside);
  }, [open]);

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
      <button ref={toggle} aria-haspopup="menu" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => (open ? close() : setOpen(true))}>
        <Download size={14} strokeWidth={1.5} />이관 보고서 ▾
      </button>
      {open && (
        <ul ref={list} id={id} role="menu" aria-label="이관 보고서 형식" className={'report-menu-list' + (up ? ' up' : '')}>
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
