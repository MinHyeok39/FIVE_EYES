export default function Panel({title, subtitle, children, className = ''}) {
  return (
    <article className={'panel ' + className}>
      <h2 className="panel-title">{title}{subtitle && <><span className="sep">|</span><span className="sub">{subtitle}</span></>}</h2>
      {children}
    </article>
  );
}
