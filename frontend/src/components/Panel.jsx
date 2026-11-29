/**
 * The one card heading of the intro and the console: a title, a quieter subtitle, and a rule that parts them from the content.
 * tone="hud" is the intro's thin style; the console uses the default. The tone class is prefixed (panel-head-hud):
 * a bare "hud" would also match the intro's full-screen overlay rule and lift every heading out of its panel.
 */
export function PanelHead({title, subtitle, action, tone = ''}) {
  return (
    <div className={'panel-head' + (tone ? ' panel-head-' + tone : '')}>
      <h2 className="panel-title">{title}{subtitle && <><span className="sep">|</span><span className="sub">{subtitle}</span></>}</h2>
      {action}
    </div>
  );
}

export default function Panel({title, subtitle, action, children, className = ''}) {
  return (
    <article className={'panel ' + className}>
      <PanelHead title={title} subtitle={subtitle} action={action} />
      {children}
    </article>
  );
}

/**
 * Shows loading and failure as they are; a failed query never renders as an empty or zero result.
 * While loading: the same words as before between still bars (styles/motion.css). `shape` — the Dashboard only — names
 * the room kept for the content, so that the panels below do not move when it arrives.
 */
export function Load({state, shape, children}) {
  if (state.error) return <p className="load-error" role="alert">조회 실패: {state.error}</p>;
  if (!state.data) return <Skeleton shape={shape} />;
  return children(state.data);
}

function Skeleton({shape}) {
  const bar = <span className="skeleton-bar" aria-hidden="true" />;
  return (
    <div className={'skeleton' + (shape ? ' skeleton-room skeleton-' + shape : '')} role="status">
      {bar}{shape && bar}
      <p className="empty">조회 중…</p>
      {shape && bar}{bar}
    </div>
  );
}
