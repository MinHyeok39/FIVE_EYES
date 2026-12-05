import {useEffect, useId, useLayoutEffect, useRef, useState} from 'react';
import {Download, FilePen, FileText} from 'lucide-react';
import {apiDownload} from '../api';
import {useConsole} from '../lib/console';
import {REPORT_FORMATS, REPORT_TITLE, menuKey, reportName, reportUrl} from '../lib/tickets';

// One line icon per format, from the icon set the rest of the console uses (no emoji).
const FORMAT_ICONS = {md: FilePen, pdf: FileText};

/** Stays open while the file is made, so "생성 중…" and a failure have somewhere to appear. Closes on success.
 * With ticketId it downloads that ticket's report (침해사고 보고서, 12/5); any other report passes download(formatId) and its names. */
export default function ReportMenu({ticketId, download, onDownloaded, label = REPORT_TITLE, name, menuName = `${REPORT_TITLE} 형식`, floating = false, disabled = false}) {
  const {auth} = useConsole();
  const [open, setOpen] = useState(false), [up, setUp] = useState(false), [place, setPlace] = useState(null), [busy, setBusy] = useState(''), [error, setError] = useState('');
  const box = useRef(null), toggle = useRef(null), list = useRef(null), id = useId();
  const fetchFile = download || (format => apiDownload(reportUrl(ticketId, format), auth, reportName(ticketId, format)));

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
      await fetchFile(format.id);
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
    const all = items();
    const action = menuKey(e.key, open, all.indexOf(document.activeElement), all.length);
    if (!action) return;
    e.preventDefault();
    if (action.close) {
      // An open menu takes Escape for itself: a dialog holding it stays open.
      e.stopPropagation();
      close();
      toggle.current?.focus();
    } else if (action.open) {
      setOpen(true);
    } else {
      all[action.focus]?.focus();
    }
  }

  return (
    <div className="report-menu" ref={box} onKeyDown={onKey}>
      <button ref={toggle} aria-haspopup="menu" aria-expanded={open} aria-controls={open ? id : undefined} aria-label={name || `${ticketId} ${REPORT_TITLE}`}
              disabled={disabled} onClick={() => (open ? close() : setOpen(true))}>
        <Download size={14} strokeWidth={1.5} />{label} ▾
      </button>
      {open && (
        <ul ref={list} id={id} role="menu" aria-label={menuName} className={'report-menu-list' + (up ? ' up' : '')} style={place || undefined}>
          {REPORT_FORMATS.map(format => {
            const Icon = FORMAT_ICONS[format.id];
            return (
              <li key={format.id} role="none">
                <button role="menuitem" tabIndex={-1} disabled={Boolean(busy) && busy !== format.id} aria-busy={busy === format.id} onClick={() => choose(format)}>
                  <Icon size={14} strokeWidth={1.5} aria-hidden="true" />{busy === format.id ? '생성 중…' : format.label}
                </button>
              </li>
            );
          })}
          {error && <li role="none"><p className="report-menu-error" role="alert">{error}</p></li>}
        </ul>
      )}
    </div>
  );
}
