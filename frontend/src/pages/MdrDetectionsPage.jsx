import {useEffect, useRef, useState} from 'react';
import {X} from 'lucide-react';
import {api, apiSend} from '../api';
import ExternalLink from '../components/ExternalLink';
import Link from '../components/Link';
import MdrSimilarDialog from '../components/MdrSimilarDialog';
import Panel, {Load} from '../components/Panel';
import {useConsole, useData} from '../lib/console';
import {EXTERNAL} from '../lib/externalConfig';
import {falconDetectionsUrl} from '../lib/externalTools';
import {num} from '../lib/format';
import {scrollToBox} from '../lib/pageScroll';
import {navigate} from '../lib/router';
import {STATUSES, ticketHref} from '../lib/tickets';
import {useApi} from '../lib/useApi';
import {ATTACH_CLOSED_NOTE, BLOCKED_FILTER, HOST, LINKED_NOTE, PAGE, RANGES, RANGE_KEYS, SEVERITY_FILTER, TACTIC_MAX,
        attachGroups, blockedLabel, createStep, detectionLabel, isBlocked, kstStamp, linkedTickets, linkedText, sevColor, sevLabel} from '../lib/mdrDetections';

const MDR_PATH = '/console/mdr';
const RANGE_LABEL = Object.fromEntries(RANGES);

/** 교차 중복·종결 등 첨부 오류를 토스트로. 다른 티켓이면 링크용 ticketId를 돌려준다. */
function toastAttachError(err, showToast) {
  if (err.code === 'on_other_ticket') { showToast('이미 다른 티켓에 있는 탐지입니다', 'warn'); return err.ticketId || null; }
  if (err.code === 'already_attached') showToast('이미 이 티켓에 있는 탐지입니다', 'warn');
  else if (err.code === 'closed') showToast('종결된 티켓입니다. 재개 후 추가하세요', 'warn');
  else if (err.code === 'mdr_not_found') showToast('Splunk(fiveeyes_mdr)에서 확인되지 않아 저장하지 않았습니다', 'warn');
  else showToast(err.message, 'warn');
  return null;
}

function AttachExisting({detectionKey, auth, showToast, onDone}) {
  const tickets = useApi('/api/tickets?limit=50', auth);
  const [pick, setPick] = useState('');
  const [busy, setBusy] = useState(false);
  const [linkTo, setLinkTo] = useState(null);
  async function submit(e) {
    e.preventDefault();
    if (!pick) return;
    setBusy(true); setLinkTo(null);
    try {
      await apiSend(`/api/tickets/${pick}/mdr-detections`, auth, 'POST', {detection_keys: [detectionKey]});
      showToast('티켓 ' + pick + '에 추가됨');
      onDone(pick);
    } catch (err) {
      setLinkTo(toastAttachError(err, showToast));
    } finally {
      setBusy(false);
    }
  }
  const groups = attachGroups(tickets.data?.rows);
  return (
    <form className="mdr-attach-form" onSubmit={submit}>
      {groups.some(g => g.disabled) && <p className="form-note mdr-attach-note">{ATTACH_CLOSED_NOTE}</p>}
      <label>기존 티켓에 추가
        <select aria-label="티켓 선택" value={pick} onChange={e => setPick(e.target.value)}>
          <option value="">티켓 선택…</option>
          {/* 추가 거부 기준은 백엔드와 동일: 종결(status=closed)만 비활성. 그 외 상태(접수·분석·대응·CERT 이관)는 선택 가능.
              실제 상태 라벨을 함께 보여 종결과 'CERT 이관'이 헷갈리지 않게 한다. 묶음 순서는 lib attachGroups. */}
          {groups.map(g => (
            <optgroup key={g.key} label={g.label} disabled={g.disabled}>
              {g.rows.map(t => (
                <option key={t.id} value={t.id} disabled={g.disabled}>
                  {t.id} · {STATUSES[t.status]?.label || t.status} · {t.title?.slice(0, 36)}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
      </label>
      <button className="primary" disabled={!pick || busy}>추가</button>
      {linkTo && <Link className="panel-link" to={ticketHref(linkTo)}>그 티켓 보기 →</Link>}
    </form>
  );
}

function DetailField({label, value, mono}) {
  if (value == null || value === '') return null;
  return <div className="mdr-detail-field"><dt>{label}</dt><dd className={mono ? 'mono mdr-wrap' : 'mdr-wrap'}>{value}</dd></div>;
}

/** D8: the tickets a detection is already on, as links. */
function LinkedTickets({tickets, search}) {
  return (
    <span className="mdr-linked">
      {tickets.map((t, i) => (
        <span key={t.id}>{i > 0 && ', '}<Link className="mono" to={ticketHref(t.id, search)}>{t.id}</Link> <small className="muted">{STATUSES[t.status]?.label || t.status}</small></span>
      ))}
    </span>
  );
}

/** jump: counts the presses of 상세 in the list; each one brings the page to this panel and puts the focus on its title
 * (also a press on the row already shown). onBack: 목록으로 — back to the row that was pressed; the panel stays, and so
 * does the row's mark. external: the build's outside addresses (lib/externalConfig); a test hands in its own. */
export function DetailPanel({row, auth, showToast, search, onClose, onBack, jump = 0, external = EXTERNAL}) {
  const key = row.detection_key;
  const title = useRef(null);
  useEffect(() => {
    const heading = title.current;
    if (!heading) return;
    scrollToBox(heading.closest('.panel') || heading);
    heading.focus({preventScroll: true});
  }, [key, jump]);
  const [busy, setBusy] = useState(false);
  const [attach, setAttach] = useState(false);
  const [linkTo, setLinkTo] = useState(null);
  const [check, setCheck] = useState(null);   // D8: the similar-ticket answer while its confirm dialog is open
  const linked = linkedTickets(row);
  useEffect(() => { setCheck(null); setAttach(false); setLinkTo(null); }, [key]);
  async function create() {
    const res = await apiSend('/api/tickets/mdr-detections', auth, 'POST', {detection_keys: [key]});
    showToast('티켓 생성됨 ' + res.ticket.id);
    navigate(ticketHref(res.ticket.id, search));
  }
  /** D8: ask first for tickets made from another detection of the same host and detection name; none → create at once. */
  async function createTicket() {
    setBusy(true); setLinkTo(null);
    try {
      const answer = await api(`/api/mdr/detections/${key}/similar-tickets`, auth);
      if (createStep(answer) === 'confirm') setCheck(answer);
      else await create();
    } catch (err) {
      setLinkTo(toastAttachError(err, showToast));
    } finally {
      setBusy(false);
    }
  }
  async function createAnyway() {
    setBusy(true);
    try {
      await create();
    } catch (err) {
      setCheck(null);
      setLinkTo(toastAttachError(err, showToast));
    } finally {
      setBusy(false);
    }
  }
  async function addTo(ticketId) {
    setBusy(true);
    try {
      await apiSend(`/api/tickets/${ticketId}/mdr-detections`, auth, 'POST', {detection_keys: [key]});
      showToast('티켓 ' + ticketId + '에 추가됨');
      navigate(ticketHref(ticketId, search));
    } catch (err) {
      setCheck(null);
      setLinkTo(toastAttachError(err, showToast));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel title="탐지 상세" subtitle="CrowdStrike Falcon · fiveeyes_mdr" titleRef={title}
           action={<span className="mdr-detail-head-actions">
             {onBack && <button type="button" className="link-btn" onClick={onBack}>목록으로</button>}
             <button aria-label="닫기" className="icon-btn" onClick={onClose}><X size={16} /></button>
           </span>}>
      <dl className="mdr-detail">
        <DetailField label="탐지명" value={detectionLabel(row)} />
        <DetailField label="원본 탐지명(API)" value={row.detection_name} />
        <DetailField label="단말" value={row.hostname} />
        <DetailField label="심각도" value={sevLabel(row.severity_name)} />
        <DetailField label="차단" value={blockedLabel(row.blocked, row.pattern_disposition)} />
        <DetailField label="전술" value={row.tactic} />
        <DetailField label="기법" value={[row.technique_id, row.technique].filter(Boolean).join(' · ')} />
        <DetailField label="탐지 시각" value={kstStamp(row._time)} mono />
        <DetailField label="상태" value={row.status} />
        <DetailField label="제품·플랫폼" value={[row.product, row.platform].filter(Boolean).join(' · ')} />
        <DetailField label="파일" value={row.filename} mono />
        <DetailField label="경로" value={row.filepath} mono />
        <DetailField label="명령줄" value={row.cmdline} mono />
        <DetailField label="부모 파일" value={row['parent.filename']} mono />
        <DetailField label="부모 명령줄" value={row['parent.cmdline']} mono />
        <DetailField label="SHA256" value={row.file_sha256} mono />
        <DetailField label="detection_key" value={key} mono />
        {linked.length > 0 && <DetailField label="연결 티켓" value={<LinkedTickets tickets={linked} search={search} />} />}
      </dl>
      <p className="form-hint">명령줄·경로의 사용자 폴더명은 수집기가 ***로 가린 값입니다.</p>
      {linked.length > 0 && (
        <p className="form-note block-reason mdr-linked-note" role="note">
          <Link to={ticketHref(linked[0].id, search)}>{linkedText(linked)}</Link> — {LINKED_NOTE}
        </p>
      )}
      <div className="form-actions mdr-detail-actions">
        <button className="primary" disabled={busy || linked.length > 0} onClick={createTicket}>{busy && !check ? '확인 중…' : '티켓 생성'}</button>
        <button disabled={busy || linked.length > 0} onClick={() => setAttach(a => !a)}>기존 티켓에 추가</button>
        {linkTo && <Link className="panel-link" to={ticketHref(linkTo)}>그 티켓 보기 →</Link>}
        {/* The console's detection list, its first screen only: nothing of this detection goes into the address. */}
        <ExternalLink href={falconDetectionsUrl(external.falcon)}>Falcon 콘솔 열기</ExternalLink>
      </div>
      {attach && !linked.length && <AttachExisting detectionKey={key} auth={auth} showToast={showToast}
                                 onDone={id => { setAttach(false); navigate(ticketHref(id, search)); }} />}
      {check && <MdrSimilarDialog check={check} busy={busy} search={search} onAdd={addTo} onCreate={createAnyway} onCancel={() => setCheck(null)} />}
    </Panel>
  );
}

export default function MdrDetectionsPage() {
  const {auth, rawSearch, showToast, search} = useConsole();
  const params = new URLSearchParams(rawSearch);
  const range = RANGE_KEYS.includes(params.get('range')) ? params.get('range') : '24h';
  const host = (params.get('host') || '').slice(0, 63);
  const severity = SEVERITY_FILTER.includes(params.get('severity')) ? params.get('severity') : '';
  const blocked = ['true', 'false'].includes(params.get('blocked')) ? params.get('blocked') : 'all';
  const tactic = (params.get('tactic') || '').slice(0, TACTIC_MAX);
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const anyFilter = Boolean(host || severity || blocked !== 'all' || tactic);
  const [hostInput, setHostInput] = useState(host);
  const [tacticInput, setTacticInput] = useState(tactic);
  const [selected, setSelected] = useState(null);
  // 상세: the row is marked and the page goes to the detail panel (DetailPanel, by `jump`). 목록으로: the page comes
  // back to that row and its 상세 button has the focus; the row keeps its mark and the panel stays.
  const [jump, setJump] = useState(0);
  const selectedRow = useRef(null);
  const openDetail = key => { setSelected(key); setJump(n => n + 1); };
  const backToRow = () => {
    const row = selectedRow.current;
    if (!row) return;
    scrollToBox(row);
    row.querySelector('button')?.focus({preventScroll: true});
  };
  useEffect(() => setHostInput(host), [host]);
  useEffect(() => setTacticInput(tactic), [tactic]);

  const query = new URLSearchParams({range, limit: PAGE, offset});
  if (host) query.set('host', host);
  if (severity) query.set('severity', severity);
  if (blocked !== 'all') query.set('blocked', blocked);
  if (tactic) query.set('tactic', tactic);
  // useData(ownQuery=자체 질의): 네트워크 필터를 붙이지 않으면서 상단 상태·마지막 갱신에 반영된다.
  const list = useData('/api/mdr/detections', null, query.toString());

  const change = patch => {
    const next = new URLSearchParams(rawSearch);
    next.delete('offset');
    Object.entries(patch).forEach(([k, v]) => { if (v) next.set(k, v); else next.delete(k); });
    const text = next.toString();
    navigate(MDR_PATH + (text ? '?' + text : ''));
  };
  const submitText = e => {
    e.preventDefault();
    const h = hostInput.trim(), t = tacticInput.trim();
    if (h && !HOST.test(h)) { showToast('단말 이름은 영문·숫자·하이픈 1~63자', 'warn'); return; }
    change({host: h, tactic: t});
  };

  const rows = list.data?.rows || [];
  const sel = rows.find(r => r.detection_key === selected) || null;

  return (
    <>
      <Panel title="단말 탐지(MDR)" subtitle="MDR(SK쉴더스) · CrowdStrike Falcon · fiveeyes_mdr · 시각 KST">
        <div className="mdr-filter-tabs" role="tablist" aria-label="기간">
          {RANGES.map(([k, label]) => (
            <button key={k} role="tab" aria-selected={range === k} onClick={() => change({range: k})}>{label}</button>
          ))}
        </div>
        <form className="searchbar mdr-searchbar" onSubmit={submitText}>
          <input aria-label="단말 이름" maxLength={63} value={hostInput} onChange={e => setHostInput(e.target.value)} placeholder="단말 이름…" />
          <input aria-label="전술" maxLength={TACTIC_MAX} value={tacticInput} onChange={e => setTacticInput(e.target.value)} placeholder="전술(tactic)…" />
          <select aria-label="심각도" value={severity} onChange={e => change({severity: e.target.value})}>
            <option value="">모든 심각도</option>{SEVERITY_FILTER.map(s => <option key={s} value={s}>{sevLabel(s)}</option>)}
          </select>
          <select aria-label="차단 여부" value={blocked} onChange={e => change({blocked: e.target.value === 'all' ? '' : e.target.value})}>
            {BLOCKED_FILTER.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
          </select>
          <button className="primary">검색</button>
        </form>
        <Load state={list}>{d => (d.rows.length ? (
          <div className="table-wrap">
            <table className="event-table mdr-detections-table">
              <thead><tr><th>탐지 시각</th><th>단말</th><th>심각도</th><th>전술</th><th>기법</th><th>탐지명</th><th>차단</th><th>티켓</th><th></th></tr></thead>
              <tbody>{d.rows.map(r => (
                <tr key={r.detection_key} ref={r.detection_key === selected ? selectedRow : undefined} className={r.detection_key === selected ? 'selected' : undefined}>
                  <td className="mono">{kstStamp(r._time)}</td>
                  <td>{r.hostname || <span className="muted">—</span>}</td>
                  <td><span className="badge" style={{borderColor: sevColor(r.severity_name), color: sevColor(r.severity_name)}}>{sevLabel(r.severity_name)}</span></td>
                  <td>{r.tactic || <span className="muted">—</span>}</td>
                  <td className="mono">{r.technique_id || <span className="muted">—</span>}</td>
                  <td className="mdr-detection" title={`${detectionLabel(r)} (${r.detection_name || ''})`}>
                    {detectionLabel(r)}{r.detection_name && <small className="mdr-detection-sub">{r.detection_name}</small>}
                  </td>
                  <td>{isBlocked(r.blocked, r.pattern_disposition) ? '차단' : <span className="muted">{blockedLabel(r.blocked, r.pattern_disposition)}</span>}</td>
                  <td className="mdr-ticket-cell">{linkedTickets(r).length
                    ? <Link className="mono" to={ticketHref(linkedTickets(r)[0].id, search)} title={linkedText(linkedTickets(r))}>{linkedTickets(r)[0].id}{linkedTickets(r).length > 1 && <small className="muted"> 외 {linkedTickets(r).length - 1}</small>}</Link>
                    : <span className="muted">—</span>}</td>
                  <td><button className="link-btn" aria-expanded={r.detection_key === selected} onClick={() => openDetail(r.detection_key)}>상세</button></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        ) : <p className="empty">{anyFilter ? '조건에 맞는 탐지가 없습니다.' : `선택 기간(최근 ${RANGE_LABEL[range]})에 단말 탐지가 없습니다.`}</p>)}</Load>
        <div className="pagination">
          <small>{list.data ? `${num(rows.length ? offset + 1 : 0)}–${num(offset + rows.length)}` : ''}</small>
          <button disabled={!offset} onClick={() => change({offset: String(Math.max(0, offset - PAGE))})}>이전</button>
          <button disabled={!list.data?.has_more} onClick={() => change({offset: String(offset + PAGE)})}>다음</button>
        </div>
      </Panel>
      {sel && <DetailPanel row={sel} auth={auth} showToast={showToast} search={search} jump={jump} onBack={backToRow} onClose={() => setSelected(null)} />}
    </>
  );
}
