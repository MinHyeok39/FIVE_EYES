import {useEffect, useState} from 'react';
import {RefreshCw, X} from 'lucide-react';
import {RANGES, customRangeError} from '../lib/filters';
import {ENGINES} from '../lib/format';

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

export default function FilterBar({filters, options, onChange, onReset, loading, onRefresh, extra = null}) {
  const lists = optionLists(options);
  const [customOpen, setCustomOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [start, setStart] = useState(filters.earliest), [end, setEnd] = useState(filters.latest), [customError, setCustomError] = useState('');
  useEffect(() => { setStart(filters.earliest); setEnd(filters.latest); }, [filters.earliest, filters.latest]);

  const labelOf = (list, value) => list.find(([v]) => v === value)?.[1] || value;
  const chips = [
    filters.custom && [`기간 ${filters.earliest.replace('T', ' ')} ~ ${filters.latest.replace('T', ' ')}`, {custom: false, earliest: '', latest: ''}],
    !filters.excludeSystem && ['시스템 트래픽 포함', {excludeSystem: true}],
    filters.attacker && [`공격자 ${labelOf(lists.attackers, filters.attacker)}`, {attacker: ''}],
    filters.iface && [`인터페이스 ${labelOf(lists.interfaces, filters.iface)}`, {iface: ''}],
    filters.src && [`출발지 ${filters.src}`, {src: ''}],
    filters.dport && [`목적지 포트 ${filters.dport}`, {dport: ''}],
    filters.engine && [`엔진 ${labelOf(lists.engines, filters.engine)}`, {engine: ''}],
    filters.action && [`동작 ${labelOf(lists.actions, filters.action)}`, {action: ''}],
    filters.type && [`유형 ${filters.type}`, {type: ''}],
  ].filter(Boolean);

  function applyCustom(e) {
    e.preventDefault();
    const problem = customRangeError(start, end);
    setCustomError(problem);
    if (problem) return;
    onChange({custom: true, earliest: start, latest: end});
    setCustomOpen(false);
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
        <label className="check-field"><input type="checkbox" checked={filters.excludeSystem} onChange={e => onChange({excludeSystem: e.target.checked})} />시스템 트래픽 제외</label>
        <div className="range-group" role="group" aria-label="기간">
          {RANGES.map(([k, text]) => (
            <button key={k} type="button" aria-pressed={!filters.custom && filters.range === k} onClick={() => onChange({range: k, custom: false, earliest: '', latest: ''})}>{text}</button>
          ))}
          <button type="button" aria-pressed={filters.custom} aria-expanded={customOpen} onClick={() => setCustomOpen(o => !o)}>기간 지정 ▾</button>
        </div>
        <button type="button" aria-expanded={moreOpen} onClick={() => setMoreOpen(o => !o)}>상세 필터 ▾</button>
        <button type="button" className="icon-button square" aria-label="새로고침" title="새로고침" disabled={loading} onClick={onRefresh}><RefreshCw size={15} strokeWidth={1.5} className={loading ? 'spin' : ''} /></button>
        {extra}
      </div>
      {customOpen && (
        <form className="filter-row detail" onSubmit={applyCustom}>
          <label className="field">시작 (KST)<input className="mono" type="datetime-local" value={start} onChange={e => setStart(e.target.value)} /></label>
          <label className="field">종료 (KST)<input className="mono" type="datetime-local" value={end} onChange={e => setEnd(e.target.value)} /></label>
          <button className="primary">적용</button>
          <small>최대 7일</small>
          {customError && <span className="field-error" role="alert">{customError}</span>}
        </form>
      )}
      {moreOpen && (
        <div className="filter-row detail">
          <Select label="인터페이스" value={filters.iface} options={lists.interfaces} onChange={v => onChange({iface: v})} />
          <CommitInput label="출발지 IP" value={filters.src} maxLength={45} placeholder="10.10.10.100" onCommit={v => onChange({src: v})} />
          <CommitInput label="목적지 포트" value={filters.dport} inputMode="numeric" maxLength={5} placeholder="80" onCommit={v => onChange({dport: v})} />
          <Select label="엔진" value={filters.engine} options={lists.engines} onChange={v => onChange({engine: v})} />
          <Select label="동작" value={filters.action} options={lists.actions} onChange={v => onChange({action: v})} />
          <Select label="공격 유형" value={filters.type} options={lists.types} onChange={v => onChange({type: v})} />
        </div>
      )}
      {chips.length > 0 && (
        <div className="chips">
          {chips.map(([text, patch]) => <button key={text} type="button" className="chip" onClick={() => onChange(patch)}>{text}<X size={12} aria-label="해제" /></button>)}
          <button type="button" className="link-button" onClick={onReset}>초기화</button>
        </div>
      )}
    </div>
  );
}
