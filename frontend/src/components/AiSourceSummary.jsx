import React, {useState} from 'react';
import AiSourceDialog from './AiSourceDialog';
import {useConsole} from '../lib/console';
import {sourceSummaryText} from '../lib/ml';
import {MAX_SUMMARY_SOURCES, useMlMeta} from '../lib/useMl';
import {useApi} from '../lib/useApi';

// ② 요약 줄(IDS 티켓 상세·공격자 화면): "이 출발지의 AI 38점 이상 요청 N건(요청 단위 대조 아님)". N을 누르면 같은 출발지 AI 기록.
// data는 /api/ml/source-summary 또는 /api/ml/tickets/{id}/source-summary 응답. 꺼짐·DEMO·실패면 아무것도 그리지 않는다.
// scope: 'ticket'(IDS 티켓 상세) 또는 'range'(공격자 화면 선택 기간). 문구 괄호에 기간을 적는다.
export default function AiSourceSummary({data, meta, onOpen, scope}) {
  if (!data || data.mode !== 'live' || !data.counts) return null;
  const entries = Object.entries(data.counts);
  if (!entries.length) return null;
  return (
    <ul className="ml-summary" aria-label="AI 위험도 요약(참고용)">
      {entries.map(([src, count]) => (
        <li key={src}>
          <span className="mono">{src}</span>{' · '}
          {count > 0 && onOpen
            ? <button className="link-button" onClick={() => onOpen(src)}>{sourceSummaryText(count, meta, scope)}</button>
            : <span className="muted">{sourceSummaryText(count, meta, scope)}</span>}
        </li>
      ))}
    </ul>
  );
}

// 공격자 화면 "공격자 타임라인" 아래(F6). 선택 기간(타임라인과 같은 범위)의 공격자 IP 전부를 검색 1회로. 꺼져 있으면 요청도 없다.
export function AttackerAiLine({ips, earliest, latest}) {
  const {auth, tick} = useConsole();
  const meta = useMlMeta();
  const [open, setOpen] = useState('');
  const list = [...new Set((ips || []).filter(Boolean))].slice(0, MAX_SUMMARY_SOURCES);
  const url = meta && list.length && earliest && latest
    ? `/api/ml/source-summary?src=${list.map(encodeURIComponent).join(',')}&earliest=${Math.floor(earliest)}&latest=${Math.ceil(latest)}` : null;
  const state = useApi(url, auth, tick);
  if (!url) return null;
  return (
    <>
      {state.error ? <p className="ml-small muted">AI 위험도 요약을 읽지 못했습니다: {state.error}</p> : <AiSourceSummary data={state.data} meta={meta} onOpen={setOpen} scope="range" />}
      {open && <AiSourceDialog src={open} meta={meta} onClose={() => setOpen('')} />}
    </>
  );
}
