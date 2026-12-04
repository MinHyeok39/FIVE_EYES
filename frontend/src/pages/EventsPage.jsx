import {useEffect, useState} from 'react';
import {Search, X} from 'lucide-react';
import EventTable from '../components/EventTable';
import Panel, {Load} from '../components/Panel';
import {TicketAttachForm, TicketCreateForm} from '../components/TicketForm';
import {useConsole, useData} from '../lib/console';
import {names, num, stamp} from '../lib/format';
import {alertRange, alertRangeQuery, withoutAlertRange} from '../lib/alerts';
import {navigate} from '../lib/router';
import {MAX_EVENTS} from '../lib/tickets';
import {AI_SUSPECT, aiSuspectLabel, aiSuspectTip, isWebRow} from '../lib/ml';
import {useMlMeta, useWebRisk} from '../lib/useMl';

const PAGE = 50;

/** 목록 요청 인자. AI 위험도 조건(ai=suspect)이 켜져 있으면 소스는 Apache 웹 하나다(서버도 그렇게 본다). */
export function listParams({source, q, offset, ai}) {
  return new URLSearchParams({view: 'parsed', limit: PAGE, source: ai ? 'fiveeyes_web' : source, q, offset, ...(ai ? {ai} : {})});
}

/** Chosen events stay chosen across pages, so one ticket can hold evidence from several. */
function SelectionForm({rows, mode, onClose}) {
  useEffect(() => {
    const onKey = e => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  const Form = mode === 'create' ? TicketCreateForm : TicketAttachForm;
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section role="dialog" aria-modal="true" aria-label="선택한 이벤트로 티켓 작업" className="modal ticket-modal" onClick={e => e.stopPropagation()}>
        <div className="modal-head"><h2>선택한 이벤트 {num(rows.length)}건</h2><button aria-label="닫기" onClick={onClose}><X size={16} /></button></div>
        <Form rows={rows} onCancel={onClose} />
      </section>
    </div>
  );
}

export default function EventsPage({onDetail}) {
  const {eventParams, changeEventParams, filters, rawSearch} = useConsole();
  const {source, q, offset, ai: aiScope} = eventParams;
  // AI 위험도 조건(2026-12-04, ?ai=suspect): Dashboard AI 의심 요청 칸과 같은 기준의 웹 요청만. 켜져 있으면 소스는 Apache 웹 하나다.
  const shownSource = aiScope ? 'fiveeyes_web' : source;
  const params = listParams(eventParams);
  // Opened from an alert: the list shows the alert's minutes and source; the console filters (and the other menus) keep theirs.
  const scope = alertRange(rawSearch);
  const events = useData('/api/events', params.toString(), scope ? alertRangeQuery(filters, scope) : undefined);
  // AI 위험도 열(2단계): 꺼짐·DEMO·웹 행 없음이면 ai는 null이고 표·상세는 그대로다. 이벤트 목록 요청과 따로 묻는다.
  const meta = useMlMeta();
  const ai = useWebRisk(events.data?.rows, meta);
  const setAiScope = on => changeEventParams({ai: on ? AI_SUSPECT : '', source: on ? 'fiveeyes_web' : source, offset: 0});
  const detailWithAi = r => onDetail(isWebRow(r) ? {...r, ml_risk: {item: ai.items[r.event_key], meta}} : r);
  const [term, setTerm] = useState(q);
  useEffect(() => setTerm(q), [q]);
  const [chosen, setChosen] = useState(new Map()), [form, setForm] = useState(null);
  const selection = {
    has: r => chosen.has(r.event_key),
    full: chosen.size >= MAX_EVENTS,
    toggle: r => setChosen(current => {
      const next = new Map(current);
      if (!next.delete(r.event_key)) next.set(r.event_key, r);
      return next;
    }),
  };
  return (
    <Panel title="이벤트 탐색" subtitle="최신순">
      <form className="searchbar" onSubmit={e => { e.preventDefault(); changeEventParams({q: term, offset: 0}); }}>
        <Search size={16} strokeWidth={1.5} />
        <input aria-label="원본 로그 검색" maxLength={200} value={term} onChange={e => setTerm(e.target.value)} placeholder="IP, SID, URL 등 원본 로그 문자열 검색…" />
        <select aria-label="로그 소스" value={shownSource} disabled={Boolean(aiScope)} title={aiScope ? 'AI 위험도 조건은 Apache 웹 요청만 봅니다' : undefined} onChange={e => changeEventParams({source: e.target.value, offset: 0})}>
          <option value="all">모든 소스</option>
          {Object.entries(names).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        {(meta || aiScope) && (
          <label className="check-field ai-scope-field" title={aiSuspectTip(meta)}>
            <input type="checkbox" checked={Boolean(aiScope)} onChange={e => setAiScope(e.target.checked)} />{aiSuspectLabel(meta)}
          </label>
        )}
        <button className="primary">검색</button>
      </form>
      {scope && (
        <p className="alert-scope" role="status">
          <b>경보에서 연 범위</b> <span className="mono">{stamp(scope.earliest)} – {stamp(scope.latest)}</span>{scope.src && <> · 출발지 <span className="mono">{scope.src}</span></>}
          <span className="muted"> · 위 필터의 기간·출발지 대신 적용</span>
          <button type="button" className="link-button" onClick={() => navigate(withoutAlertRange(rawSearch))}>해제</button>
        </p>
      )}
      {aiScope && (
        <p className="alert-scope ai-scope" role="status">
          <b>{aiSuspectLabel(meta)}</b> <span>서버에 도달한 웹 요청</span>
          <span className="muted"> · 위 필터의 기간·공격자 기준 · Dashboard AI 의심 요청 칸과 같은 기준</span>
          <button type="button" className="link-button" onClick={() => setAiScope(false)}>해제</button>
        </p>
      )}
      <Load state={events}>{d => (d.rows.length ? <EventTable rows={d.rows} onDetail={ai ? detailWithAi : onDetail} selection={selection} ai={ai} /> : <p className="empty">{aiScope ? `선택 조건에 ${aiSuspectLabel(meta)} 웹 요청이 없습니다.` : '선택 조건에 이벤트가 없습니다.'}</p>)}</Load>
      {chosen.size > 0 && (
        <div className="selection-bar" role="status">
          <span>선택 <b className="mono">{num(chosen.size)}</b>건{selection.full && ` (한 번에 최대 ${num(MAX_EVENTS)}건)`}</span>
          <button className="primary" onClick={() => setForm('create')}>티켓 생성</button>
          <button onClick={() => setForm('attach')}>기존 티켓에 추가</button>
          <button className="link-button" onClick={() => setChosen(new Map())}>선택 해제</button>
        </div>
      )}
      {form && <SelectionForm rows={[...chosen.values()]} mode={form} onClose={() => setForm(null)} />}
      <div className="pagination">
        <small>{events.data?.window_note || '최신 이벤트부터 조회'} · {num(offset + 1)}–{num(offset + (events.data?.rows.length || 0))}</small>
        <button disabled={!offset} onClick={() => changeEventParams({offset: Math.max(0, offset - PAGE)})}>이전</button>
        <button disabled={!events.data?.has_more} onClick={() => changeEventParams({offset: offset + PAGE})}>다음</button>
      </div>
    </Panel>
  );
}
