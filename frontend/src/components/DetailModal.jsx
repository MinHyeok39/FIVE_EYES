import React, {useEffect, useState} from 'react';
import {X} from 'lucide-react';
import {EventAction, EventFlags, EngineBadge} from './Badges';
import {realValue} from './EventTable';
import {TicketAttachForm, TicketCreateForm} from './TicketForm';
import {display, stamp} from '../lib/format';

const FIELDS = [
  ['layer', '계층'], ['index', '인덱스'], ['host', '호스트'], ['sourcetype', '소스 타입'], ['iface_label', '인터페이스'],
  ['n_src', '출발지'], ['src_label', '출발지 라벨'], ['n_sport', '출발 포트'], ['n_dst', '목적지'], ['n_dport', '목적지 포트'], ['service', '서비스'], ['n_proto', '프로토콜'],
  ['action_label', '동작'], ['fw_direction', '방향'], ['fw_tracker', '방화벽 규칙 번호'], ['fw_ipver', 'IP 버전'],
  ['gid', 'GID'], ['sid', 'SID'], ['rev', '리비전'], ['signature', '시그니처'], ['classification', '분류'], ['priority', '우선순위'], ['threat_type', '공격 유형'], ['severity', '심각도'],
  ['http_method', 'HTTP 메서드'], ['http_path', 'URI'], ['http_status', 'HTTP 상태'], ['system_rule_label', '시스템 트래픽 규칙'],
];

const NO_KEY = 'Splunk에서 다시 확인할 수 있는 이벤트만 근거가 됩니다. 이 이벤트는 근거 키가 없습니다(DEMO 데이터 등).';

export default function DetailModal({detail, isCross, evidence, onClose, onSameSource, onSameSid}) {
  const [form, setForm] = useState(null);
  useEffect(() => {
    const onKey = e => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    document.getElementById('close-detail')?.focus();
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const src = realValue(detail.n_src), hasSid = realValue(detail.sid), isIds = detail.index === 'fiveeyes_ids';
  const fields = FIELDS.filter(([k]) => realValue(detail[k]));
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section role="dialog" aria-modal="true" aria-label="이벤트 상세" className="modal" onClick={e => e.stopPropagation()}>
        <div className="modal-head"><h2>이벤트 상세 <span className="mono muted">{stamp(detail._time)}</span></h2><button id="close-detail" aria-label="닫기" onClick={onClose}><X size={16} /></button></div>
        <div className="detail-summary">
          {detail.engine && <EngineBadge engine={detail.engine} />}
          <EventAction row={detail} />
          {isCross?.(detail) && <span className="badge cross">양쪽 탐지</span>}
          <EventFlags row={detail} />
        </div>
        <p className="detail-text">{detail.summary}</p>
        {detail.estimate && <p className="detail-text muted">{detail.estimate.label}. 근거: {detail.estimate.basis}</p>}
        <div className="detail-actions">
          <button disabled={!src} onClick={() => onSameSource(src)}>같은 출발지 이벤트 보기</button>
          {isIds && hasSid && <button onClick={() => onSameSid(detail)}>같은 SID 보기</button>}
          {!evidence && (
            <>
              <button className="primary" disabled={!detail.event_key} title={detail.event_key ? undefined : NO_KEY} onClick={() => setForm('create')}>티켓 생성</button>
              <button disabled={!detail.event_key} title={detail.event_key ? undefined : NO_KEY} onClick={() => setForm('attach')}>기존 티켓에 추가</button>
            </>
          )}
        </div>
        {form === 'create' && <TicketCreateForm rows={[detail]} onCancel={() => setForm(null)} />}
        {form === 'attach' && <TicketAttachForm rows={[detail]} onCancel={() => setForm(null)} />}
        {evidence && <p className="form-note">티켓에 저장된 스냅샷입니다.{detail.raw_truncated ? ' 원본 로그는 앞부분만 저장되었습니다.' : ''}</p>}
        <dl>{fields.map(([k, label]) => <React.Fragment key={k}><dt>{label}</dt><dd>{display(String(detail[k]))}</dd></React.Fragment>)}</dl>
        <h3>원본 로그</h3>
        <pre>{detail._raw}</pre>
      </section>
    </div>
  );
}
