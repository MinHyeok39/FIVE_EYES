/**
 * The one card heading of the intro and the console: a title, a quieter subtitle, and a rule that parts them from the content.
 * tone="hud" is the intro's thin style; the console uses the default. The tone class is prefixed (panel-head-hud):
 * a bare "hud" would also match the intro's full-screen overlay rule and lift every heading out of its panel.
 * titleRef — only where a screen moves the reader to the panel (the MDR detail) — makes the title focusable by code.
 */
export function PanelHead({title, subtitle, action, tone = '', titleRef}) {
  return (
    <div className={'panel-head' + (tone ? ' panel-head-' + tone : '')}>
      <h2 className="panel-title" ref={titleRef} tabIndex={titleRef ? -1 : undefined}>{title}{subtitle && <><span className="sep">|</span><span className="sub">{subtitle}</span></>}</h2>
      {action}
    </div>
  );
}

export default function Panel({title, subtitle, action, children, className = '', titleRef}) {
  return (
    <article className={'panel ' + className}>
      <PanelHead title={title} subtitle={subtitle} action={action} titleRef={titleRef} />
      {children}
    </article>
  );
}

/**
 * Shows loading and failure as they are; a failed query never renders as an empty or zero result.
 * While loading: the same words as before between still bars (styles/motion.css).
 * `ghost` — the Dashboard only — is the content's own structure with placeholder rows. It is laid out hidden under the
 * words, so the panel is already as tall as its content will be at any width, and the panels below do not move.
 */
export function Load({state, ghost, children}) {
  if (state.error) return <p className="load-error" role="alert">조회 실패: {state.error}</p>;
  if (!state.data) return <Skeleton ghost={ghost} />;
  return children(state.data);
}

const BAR = <span className="skeleton-bar" aria-hidden="true" />;

function Skeleton({ghost}) {
  if (!ghost) return <div className="skeleton">{BAR}<p className="empty">조회 중…</p>{BAR}</div>;
  return (
    <div className="skeleton skeleton-held">
      <div className="skeleton-ghost" aria-hidden="true" inert>{ghost}</div>
      <div className="skeleton-cover">{BAR}{BAR}<p className="empty">조회 중…</p>{BAR}{BAR}</div>
    </div>
  );
}
