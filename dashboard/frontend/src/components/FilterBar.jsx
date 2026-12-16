import {useCallback, useEffect, useRef, useState} from 'react';
import {RefreshCw} from 'lucide-react';
import {DETAIL_KEYS, MENU_RESET, RANGES, customRangeError, detailCount} from '../lib/filters';
import {ENGINES, clock, fullStamp} from '../lib/format';
import {useDismiss} from '../lib/useDismiss';

function Select({label, value, options, onChange}) {
  return (
    <label className="field">
      {label}
      <select value={value} onChange={e => onChange(e.target.value)}>
        <option value="">전체</option>
        {options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}
      </select>
    </label>
  );
}

/** Text filters reach the URL (and the API) only on Enter or blur, not on every keystroke. */
function CommitInput({label, value, onCommit, ...rest}) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  const commit = () => { if (text.trim() !== value) onCommit(text.trim()); };
  return (
    <label className="field">
      {label}
      <input className="mono" value={text} onChange={e => setText(e.target.value)} onBlur={commit} onKeyDown={e => { if (e.key === 'Enter') commit(); }} {...rest} />
    </label>
  );
}

function optionLists(options) {
  if (!options) return {attackers: [], interfaces: [], engines: [], actions: [], types: []};
  return {
    attackers: [...options.attackers.map(a => [a.id, a.name]), [options.other_attacker, '기타']],
    interfaces: options.interfaces.map(i => [i.id, i.label]),
    engines: options.engines.map(e => [e, ENGINES[e]?.[0] || e]),
    actions: options.actions.map(a => [a.id, a.label]),
    types: options.types.map(t => [t, t]),
  };
}

/** A button and what it opens, closed by a press outside or Esc (lib/useDismiss). */
function usePopover() {
  const [open, setOpen] = useState(false);
  const box = useRef(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(open, close, box);
  return {open, setOpen, box, close};
}

export const AUTO_ON = '자동 60초';
export const AUTO_OFF = '자동 꺼짐';

/**
 * 갱신 묶음(2026-12-04): 새로고침 · 마지막 검색 시각 · 자동 갱신, 테두리 하나. '마지막 검색'이라는 말과 날짜는 시각의 툴팁에 있다.
 * 시각을 눌러도 새로고침, '자동 60초'를 누르면 자동 갱신을 켜고 끈다(켜짐 초록 점, 꺼짐 회색 점과 '자동 꺼짐').
 * label·waiting: Splunk를 읽지 않는 티켓 화면은 '마지막 조회'·'조회 중'(티켓 저장소를 마지막으로 읽은 시각).
 */
export function RefreshGroup({lastSearch, loading, onRefresh, auto, onAuto, label = '마지막 검색', waiting = '검색 중'}) {
  const refresh = () => { if (!loading) onRefresh(); };
  return (
    <div className="seg refresh-seg" role="group" aria-label="갱신">
      <button type="button" className="seg-icon" aria-label="새로고침" title="새로고침" disabled={loading} onClick={refresh}>
        <RefreshCw size={15} strokeWidth={1.5} className={loading ? 'spin' : ''} />
      </button>
      <button type="button" className="mono last-search" title={lastSearch ? `${label} ${fullStamp(lastSearch)} · 누르면 새로고침` : waiting} onClick={refresh}>
        {lastSearch ? clock(lastSearch) : waiting}
      </button>
      <button type="button" className="auto-toggle" aria-pressed={auto} title={auto ? '60초마다 자동 갱신 · 누르면 끔' : '자동 갱신 꺼짐 · 누르면 60초마다 갱신'} onClick={() => onAuto(!auto)}>
        <i className={auto ? 'auto-dot on' : 'auto-dot'} aria-hidden="true" />{auto ? AUTO_ON : AUTO_OFF}
      </button>
    </div>
  );
}

export const SYSTEM_INCLUDED = '시스템 트래픽 포함';

/**
 * 필터 줄(2026-12-04, Dashboard 상단 바와 공격자·탐지·방화벽·웹·이벤트 탐색 화면이 같이 쓴다).
 * 공격자 선택 · 기간(1시간·24시간·7일·기간 지정, 테두리 하나의 붙은 버튼) · '필터 ▾'(맨 위 시스템 트래픽 제외, 그 아래 상세 필터)
 * · 시스템 트래픽을 넣으면 주황 '시스템 트래픽 포함' · 갱신 묶음. 상세 필터를 쓰면 '필터' 옆에 그 개수. 값은 전처럼 주소(URL)에 들어간다.
 * 기간 지정 칸과 필터 메뉴는 바깥을 누르거나 Esc로 닫힌다.
 */
export default function FilterBar({filters, options, onChange, loading, onRefresh, lastSearch, auto, onAuto}) {
  const lists = optionLists(options);
  const period = usePopover(), menu = usePopover();
  const [start, setStart] = useState(filters.earliest), [end, setEnd] = useState(filters.latest), [customError, setCustomError] = useState('');
  useEffect(() => { setStart(filters.earliest); setEnd(filters.latest); }, [filters.earliest, filters.latest]);
  const count = detailCount(filters);
  const customText = filters.custom ? `${filters.earliest.replace('T', ' ')} ~ ${filters.latest.replace('T', ' ')}` : '';

  function applyCustom(e) {
    e.preventDefault();
    const problem = customRangeError(start, end);
    setCustomError(problem);
    if (problem) return;
    onChange({custom: true, earliest: start, latest: end});
    period.close();
  }

  return (
    <div className="filters">
      <div className="filter-row">
        <label className="field attacker-field">
          공격자
          <select value={filters.attacker} onChange={e => onChange({attacker: e.target.value})}>
            <option value="">전체</option>
            {lists.attackers.map(([v, text]) => <option key={v} value={v}>{text}</option>)}
          </select>
        </label>
        <div className="pop-anchor" ref={period.box}>
          <div className="seg range-seg" role="group" aria-label="기간">
            {RANGES.map(([k, text]) => (
              <button key={k} type="button" aria-pressed={!filters.custom && filters.range === k} onClick={() => { onChange({range: k, custom: false, earliest: '', latest: ''}); period.close(); }}>{text}</button>
            ))}
            <button type="button" aria-pressed={filters.custom} aria-expanded={period.open} aria-haspopup="dialog" title={customText ? `기간 ${customText}` : '시작·종료 시각 지정(최대 7일)'} onClick={() => period.setOpen(o => !o)}>기간 지정 ▾</button>
          </div>
          {period.open && (
            <form className="pop period-pop" role="dialog" aria-label="기간 지정" onSubmit={applyCustom}>
              <label className="field">시작 (KST)<input className="mono" type="datetime-local" value={start} onChange={e => setStart(e.target.value)} /></label>
              <label className="field">종료 (KST)<input className="mono" type="datetime-local" value={end} onChange={e => setEnd(e.target.value)} /></label>
              <div className="pop-foot">
                <small>최대 7일</small>
                <button className="primary">적용</button>
              </div>
              {customError && <span className="field-error" role="alert">{customError}</span>}
            </form>
          )}
        </div>
        <div className="pop-anchor" ref={menu.box}>
          <button type="button" className="filter-button" aria-expanded={menu.open} aria-haspopup="dialog" title={count ? `상세 필터 ${count}개 적용` : '시스템 트래픽 제외·상세 필터'} onClick={() => menu.setOpen(o => !o)}>
            필터{count > 0 && <span className="filter-count mono" aria-label={`적용 ${count}개`}>{count}</span>} ▾
          </button>
          {menu.open && (
            <div className="pop filter-menu" role="dialog" aria-label="필터">
              <label className="check-field"><input type="checkbox" checked={filters.excludeSystem} onChange={e => onChange({excludeSystem: e.target.checked})} />시스템 트래픽 제외</label>
              <div className="filter-menu-fields">
                <Select label="인터페이스" value={filters.iface} options={lists.interfaces} onChange={v => onChange({iface: v})} />
                <CommitInput label="출발지 IP" value={filters.src} maxLength={45} placeholder="10.10.10.100" onCommit={v => onChange({src: v})} />
                <CommitInput label="목적지 포트" value={filters.dport} inputMode="numeric" maxLength={5} placeholder="80" onCommit={v => onChange({dport: v})} />
                <Select label="엔진" value={filters.engine} options={lists.engines} onChange={v => onChange({engine: v})} />
                <Select label="동작" value={filters.action} options={lists.actions} onChange={v => onChange({action: v})} />
                <Select label="공격 유형" value={filters.type} options={lists.types} onChange={v => onChange({type: v})} />
              </div>
              <div className="pop-foot">
                <button type="button" className="link-button" disabled={filters.excludeSystem && !DETAIL_KEYS.some(k => filters[k])} onClick={() => onChange(MENU_RESET)}>필터 초기화</button>
              </div>
            </div>
          )}
        </div>
        {!filters.excludeSystem && (
          <button type="button" className="warn-chip" title="시스템 트래픽(잡음)도 셉니다 · 누르면 다시 뺍니다" onClick={() => onChange({excludeSystem: true})}>{SYSTEM_INCLUDED}</button>
        )}
        <RefreshGroup lastSearch={lastSearch} loading={loading} onRefresh={onRefresh} auto={auto} onAuto={onAuto} />
      </div>
    </div>
  );
}
