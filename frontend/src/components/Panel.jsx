export default function Panel({title, subtitle, action, children, className = ''}) {
  return (
    <article className={'panel ' + className}>
      <div className="panel-head">
        <h2 className="panel-title">{title}{subtitle && <><span className="sep">|</span><span className="sub">{subtitle}</span></>}</h2>
        {action}
      </div>
      {children}
    </article>
  );
}

/** Shows loading and failure as they are; a failed query never renders as an empty or zero result. */
export function Load({state, children}) {
  if (state.error) return <p className="load-error" role="alert">조회 실패: {state.error}</p>;
  if (!state.data) return <p className="empty">조회 중…</p>;
  return children(state.data);
}
