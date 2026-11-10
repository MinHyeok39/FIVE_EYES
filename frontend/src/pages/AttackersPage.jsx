import {useMemo} from 'react';
import {Legend, StackedBars} from '../components/Charts';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {useConsole, useData} from '../lib/console';
import {ATTACKER_COLORS, TYPE_COLORS, num, stamp, typeColor, leftOutNotes} from '../lib/format';

function Profile({p, color}) {
  const {eventsHref} = useConsole();
  const max = Math.max(1, ...p.layers.map(l => l.count));
  return (
    <Panel title={<span style={{color}}>{p.name}</span>} subtitle={`${p.label}${p.active ? ' · 최근 5분 활동' : ''}`} action={<Link className="panel-link" to={eventsHref({attacker: p.id})}>이벤트 보기 →</Link>}>
      <dl className="profile-grid">
        <dt>IP</dt><dd className="mono">{p.ip}{p.past_ips.map(x => <span key={x.ip} className="muted" title={x.note}> · 옛 {x.ip}</span>)}</dd>
        <dt>첫 탐지</dt><dd className="mono">{stamp(p.first_seen)}</dd>
        <dt>마지막</dt><dd className="mono">{stamp(p.last_seen)}</dd>
        <dt>분당 이벤트</dt><dd title={p.per_minute.basis}><span className="mono">최대 {num(p.per_minute.max)} · 평균 {p.per_minute.avg}</span></dd>
      </dl>
      <h3 className="sub-title">주요 공격 유형 Top 3</h3>
      {p.top_types.length ? p.top_types.map(t => <div className="kv" key={t.type}><span><i className="swatch" style={{background: typeColor(t.type)}} />{t.type}</span><b>{num(t.count)}</b></div>) : <p className="empty small">경보 없음</p>}
      <h3 className="sub-title">주요 SID</h3>
      {p.top_sids.length ? p.top_sids.map(s => <div className="kv" key={s.sid + s.message}><span className="ellipsis" title={s.message}><span className="mono">({s.sid})</span> {s.message}</span><b>{num(s.count)}</b></div>) : <p className="empty small">경보 없음</p>}
      <h3 className="sub-title">계층별 기록 <span className="muted">단계 간 비율 아님</span></h3>
      {p.layers.map(l => (
        <div className="mini-layer" key={l.id} title={l.basis}>
          <span>{l.label}</span>
          <span className="dist-bar"><i style={{width: `${(l.count / max) * 100}%`, background: '#3FA7B5'}} /></span>
          <b>{num(l.count)}</b>
        </div>
      ))}
    </Panel>
  );
}

const WIDTH = 1000, LANE = 44;

function Swimlanes({lanes, earliest, latest}) {
  const x = t => ((t - earliest) / Math.max(1, latest - earliest)) * WIDTH;
  return (
    <div className="swimlanes">
      <div className="lane-labels">{lanes.map(l => <span key={l.id} style={{height: LANE, color: l.color}}>{l.name}</span>)}</div>
      <svg viewBox={`0 0 ${WIDTH} ${lanes.length * LANE}`} preserveAspectRatio="none" style={{height: lanes.length * LANE}} role="img" aria-label="공격자별 이벤트 시간 분포">
        {lanes.map((l, i) => <line key={l.id} x1="0" x2={WIDTH} y1={i * LANE + LANE / 2} y2={i * LANE + LANE / 2} stroke="#1E293B" vectorEffect="non-scaling-stroke" />)}
        {lanes.map((l, i) => (l.state.data?.points || []).map((p, j) => (
          <line key={`${l.id}-${j}`} x1={x(p.t)} x2={x(p.t)} y1={i * LANE + LANE / 2 - Math.min(16, 4 + Math.log2(p.count + 1) * 3)} y2={i * LANE + LANE / 2 + Math.min(16, 4 + Math.log2(p.count + 1) * 3)} stroke={p.index === 'fiveeyes_ids' ? typeColor(p.type) : '#475569'} strokeWidth="2" vectorEffect="non-scaling-stroke">
            <title>{`${stamp(p.t)} · ${p.type || (p.index === 'fiveeyes_fw' ? '방화벽' : '웹')} ${num(p.count)}건`}</title>
          </line>
        )))}
      </svg>
    </div>
  );
}

function rhythm(lanes, earliest, latest) {
  const span = Math.max(60, Math.ceil((latest - earliest) / 120 / 60) * 60), buckets = new Map();
  for (let t = Math.floor(earliest / span) * span; t <= latest; t += span) buckets.set(t, {t});
  lanes.forEach(l => {
    const minutes = new Map();
    (l.state.data?.points || []).forEach(p => minutes.set(p.t, (minutes.get(p.t) || 0) + p.count));
    minutes.forEach((n, t) => {
      const b = buckets.get(Math.floor(t / span) * span);
      if (b) b[l.id] = Math.max(b[l.id] || 0, n);
    });
  });
  return [...buckets.values()];
}

/** ids is fixed for the life of this component (the parent keys it), so the hook order inside the loop never changes. */
function Timelines({ids, attackers}) {
  const states = ids.map(id => useData(`/api/attackers/${id}/timeline`));
  const lanes = ids.map((id, i) => {
    const at = attackers.findIndex(a => a.id === id);
    return {id, state: states[i], name: at >= 0 ? attackers[at].name : '기타', color: at >= 0 ? ATTACKER_COLORS[at] : '#94A3B8'};
  });
  const first = states[0].data;
  const range = first && {earliest: first.earliest, latest: first.latest};
  const data = useMemo(() => (range ? rhythm(lanes, range.earliest, range.latest) : []), [states.map(s => s.data).join()]);
  const failed = states.find(s => s.error);
  const failure = failed && <p className="load-error" role="alert">조회 실패: {failed.error}</p>;
  const pending = <p className="empty">조회 중…</p>;
  return (
    <>
      <Panel title="공격자 타임라인" subtitle="공격자별 시간 분포 · 1분 단위">
        {failure || (range ? (
          <>
            <Swimlanes lanes={lanes} earliest={range.earliest} latest={range.latest} />
            <Legend items={[...Object.entries(TYPE_COLORS), ['방화벽·웹', '#475569']]} />
          </>
        ) : pending)}
      </Panel>
      <Panel title="공격 리듬" subtitle="공격자별 분당 이벤트 수 · 구간 최댓값">
        {failure || (range ? (
          <>
            <Legend items={lanes.map(l => [l.name, l.color])} />
            <StackedBars data={data} stacked={false} series={lanes.map(l => [l.id, l.name, l.color])} height={170} />
          </>
        ) : pending)}
      </Panel>
    </>
  );
}

export default function AttackersPage() {
  const {options, eventsHref} = useConsole();
  const view = useData('/api/attackers');
  const attackers = options?.attackers || [];
  const ids = options ? [...attackers.map(a => a.id), options.other_attacker] : [];
  return (
    <>
      <Load state={view}>{d => (
        <section className="profile-cards">{d.profiles.map((p, i) => <Profile key={p.id} p={p} color={ATTACKER_COLORS[i]} />)}</section>
      )}</Load>
      {ids.length > 0 && <Timelines key={ids.join()} ids={ids} attackers={attackers} />}
      <div className="two-even">
        <Panel title="그 밖의 출발지" subtitle="공격자 목록 밖 Top 10">
          <Load state={view}>{d => (
            <>
              {d.other_sources.length ? (
                <table className="compact">
                  <thead><tr><th>IP</th><th>라벨</th><th>마지막</th><th className="right">건수</th></tr></thead>
                  <tbody>{d.other_sources.map(s => <tr key={s.ip}><td className="mono"><Link to={eventsHref({src: s.ip})}>{s.ip}</Link></td><td className="muted ellipsis-cell" title={s.label}>{s.label}</td><td className="mono">{stamp(s.last_seen)}</td><td className="mono num right">{num(s.count)}</td></tr>)}</tbody>
                </table>
              ) : <p className="empty">해당 출발지가 없습니다.</p>}
              {leftOutNotes(d.other_sources_left_out).map(note => <p key={note} className="form-note left-out-note">{note}</p>)}
            </>
          )}</Load>
        </Panel>
        <Panel title="출발지 불명(NAT 변환됨)" subtitle="순위에서 제외">
          <Load state={view}>{d => (
            <>
              <div className="kv big"><span>이벤트</span><b>{num(d.nat_unknown.events)}</b></div>
              <div className="kv"><span>주소</span><span className="mono">{d.nat_unknown.ips.join(', ') || '—'}</span></div>
              <div className="kv" title={d.estimated.note}><span>교차 매칭 추정</span><b>{num(d.estimated.total)} / {num(d.estimated.nat_total)}</b></div>
              <small className="footnote">{d.estimated.note}. 실행 단위 묶음 보기: {d.run_grouping}</small>
            </>
          )}</Load>
        </Panel>
      </div>
    </>
  );
}
