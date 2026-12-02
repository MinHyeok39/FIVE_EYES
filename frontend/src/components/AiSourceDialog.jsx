import React, {useEffect, useState} from 'react';
import {X} from 'lucide-react';
import {useApi} from '../lib/useApi';
import {useConsole} from '../lib/console';
import {cleanText, sourceEmptyText, sourceExcludedNote, sourceShownText, sourceSummaryText, sourceUrl} from '../lib/ml';
import {num, stamp} from '../lib/format';

// 같은 출발지 AI 기록(E11). 출발지 하나를 24시간·7일로 검색 1회. 짝짓기는 하지 않는다.
const BUCKETS = [['suspect', '38점 이상'], ['ref', '참고'], ['low', '그 밖'], ['model_mismatch', '모델 불일치'], ['unscored', '채점 불가']];

export function AiSourceView({data, meta, range, onRange}) {
  const counts = data?.counts || {};
  const recent = data?.recent || [], excluded = Number(data?.excluded || 0);
  return (
    <>
      <div className="range-group" role="group" aria-label="기간">
        {['24h', '7d'].map(r => <button key={r} type="button" aria-pressed={r === range} onClick={() => onRange?.(r)}>{r === '24h' ? '24시간' : '7일'}</button>)}
      </div>
      <dl>{BUCKETS.map(([k, label]) => <React.Fragment key={k}><dt>{k === 'suspect' ? `${meta?.threshold ?? 38}점 이상` : label}</dt><dd className="mono">{num(counts[k])}</dd></React.Fragment>)}</dl>
      {excluded > 0 && <p className="ml-small muted">{sourceExcludedNote(excluded)}</p>}
      <h3>{sourceSummaryText(counts.suspect, meta)} · {sourceShownText(counts.suspect, recent.length)}</h3>
      {!recent.length ? <p className="empty">{sourceEmptyText(excluded, meta)}</p> : (
      <div className="table-wrap">
        <table className="event-table">
          <thead><tr><th>시각</th><th>요청</th><th>점수</th><th>근거(참고용)</th></tr></thead>
          <tbody>
            {recent.map((r, i) => (
              <tr key={`${r.event_key}-${i}`}>
                <td className="mono">{stamp(r.event_time)}</td>
                <td className="ellipsis-cell wide">{cleanText(r.request, 60)}</td>
                <td className="mono">{r.risk}</td>
                <td>{(r.evidence || []).map(e => cleanText(e, 30)).join(' · ') || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      )}
    </>
  );
}

// exclude: 지금 보고 있는 기록의 event_key들(이벤트 상세의 그 이벤트, AI 티켓의 점수 기록). 건수와 표에서 뺀다.
function AiSourceBody({src, meta, exclude}) {
  const {auth} = useConsole();
  const [range, setRange] = useState('24h');
  const state = useApi(sourceUrl(src, range, exclude), auth);
  return (
    <>
      {state.error ? <p className="error" role="alert">AI 기록을 읽지 못했습니다: {state.error}</p>
        : state.data ? <AiSourceView data={state.data} meta={meta} range={range} onRange={setRange} /> : <p className="muted">불러오는 중…</p>}
      <p className="ml-small muted">점수는 공격 가능성(참고용)이며 심각도가 아닙니다. 이 기록은 IDS 경보와 짝짓지 않습니다.</p>
    </>
  );
}

// 이벤트 상세 창 안에서 펼치는 꼴(창 위에 창을 겹치지 않는다: Esc 하나가 두 창을 닫지 않게).
export function AiSourcePanel({src, meta, exclude, onClose}) {
  return (
    <section className="ml-block" aria-label="같은 출발지 AI 기록">
      <div className="modal-head"><h3>같은 출발지 AI 기록 <span className="mono muted">{src}</span></h3><button aria-label="AI 기록 닫기" onClick={onClose}><X size={14} /></button></div>
      <AiSourceBody src={src} meta={meta} exclude={exclude} />
    </section>
  );
}

export default function AiSourceDialog({src, meta, exclude, onClose}) {
  useEffect(() => {
    const onKey = e => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section role="dialog" aria-modal="true" aria-label="같은 출발지 AI 기록" className="modal" onClick={e => e.stopPropagation()}>
        <div className="modal-head"><h2>같은 출발지 AI 기록 <span className="mono muted">{src}</span></h2><button aria-label="닫기" onClick={onClose}><X size={16} /></button></div>
        <AiSourceBody src={src} meta={meta} exclude={exclude} />
      </section>
    </div>
  );
}
