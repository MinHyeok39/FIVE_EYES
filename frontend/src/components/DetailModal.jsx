import React, {useEffect} from 'react';
import {X} from 'lucide-react';
import {ActionBadge, EngineBadge} from './Badges';
import {flow} from '../lib/format';

export default function DetailModal({detail, isCross, onClose}) {
  useEffect(() => {
    const onKey = e => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    document.getElementById('close-detail')?.focus();
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section role="dialog" aria-modal="true" aria-label="이벤트 상세" className="modal" onClick={e => e.stopPropagation()}>
        <div className="modal-head"><h2>이벤트 상세</h2><button id="close-detail" aria-label="닫기" onClick={onClose}><X /></button></div>
        {detail.index === 'fiveeyes_ids' && (
          <div className="detail-summary">
            <EngineBadge engine={detail.engine} /><ActionBadge action={detail.ids_action} />
            {isCross(detail) && <span className="badge cross">양쪽 탐지</span>}
            <span className="mono">{flow(detail)}</span>
          </div>
        )}
        <dl>{Object.entries(detail).filter(([k]) => k !== '_raw').map(([k, v]) => <React.Fragment key={k}><dt>{k}</dt><dd>{String(v)}</dd></React.Fragment>)}</dl>
        <h3>원본 로그</h3>
        <pre>{detail._raw}</pre>
      </section>
    </div>
  );
}
