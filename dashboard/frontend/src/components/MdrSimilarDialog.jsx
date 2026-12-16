import {useEffect, useRef, useState} from 'react';
import Link from './Link';
import {StatusBadge} from './TicketBadges';
import {SIMILAR_NOTE, firstAddable, similarChoices, similarHeading} from '../lib/mdrDetections';
import {kstText, ticketHref} from '../lib/tickets';

/** D8: before a new MDR ticket, the tickets made from another detection of the same host and detection name.
 *  [기존 티켓에 추가] puts this detection on the picked open ticket; [그래도 새로 만들기] creates as asked; [취소] does nothing. */
export default function MdrSimilarDialog({check, busy = false, search = '', onAdd, onCreate, onCancel}) {
  const choices = similarChoices(check.candidates);
  const [pick, setPick] = useState(() => firstAddable(check.candidates));
  const box = useRef(null);
  useEffect(() => { box.current?.focus(); }, []);
  const onKeyDown = e => { if (e.key === 'Escape' && !busy) onCancel(); };
  return (
    <div className="modal-backdrop" onClick={() => { if (!busy) onCancel(); }}>
      <section ref={box} tabIndex={-1} role="dialog" aria-modal="true" aria-label="비슷한 MDR 티켓 확인" className="modal ticket-modal mdr-similar"
               onClick={e => e.stopPropagation()} onKeyDown={onKeyDown}>
        <div className="modal-head"><h2>비슷한 티켓이 있습니다</h2></div>
        <p className="form-note">{similarHeading(choices.length, check.days)}</p>
        <ul className="mdr-similar-list" role="radiogroup" aria-label="추가할 티켓">
          {choices.map(c => (
            <li key={c.id} className={c.canAdd ? '' : 'closed'}>
              <label>
                <input type="radio" name="mdr-similar" value={c.id} disabled={!c.canAdd || busy} checked={pick === c.id} onChange={() => setPick(c.id)} />
                <Link className="mono" to={ticketHref(c.id, search)}>{c.id}</Link>
                <StatusBadge value={c.status} />
                <span className="mdr-similar-title">{c.title}</span>
              </label>
              <small className="muted">탐지 {c.detections}건 · 마지막 탐지 {kstText(c.last_detection_time)}{c.note && ` · ${c.note}`}</small>
            </li>
          ))}
        </ul>
        <p className="form-note">{SIMILAR_NOTE}</p>
        {check.detection_time && <p className="form-note">이 탐지 시각 {kstText(check.detection_time)}</p>}
        <div className="form-actions dialog-actions">
          <button className="primary" disabled={busy || !pick} onClick={() => onAdd(pick)}>기존 티켓에 추가</button>
          <button disabled={busy} onClick={onCreate}>그래도 새로 만들기</button>
          <button disabled={busy} onClick={onCancel}>취소</button>
        </div>
      </section>
    </div>
  );
}

