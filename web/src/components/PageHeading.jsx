// @ts-check

// `section` names the section above a sub-page's title. It is a plain label, not a link.
export function PageHeading({ title, description, actions = undefined, section = undefined }) {
  return (
    <div className="page-heading">
      <div>
        {section && <p className="page-section-label">{section}</p>}
        {/* Focusable so navigation can move keyboard focus to the new page. */}
        <h1 tabIndex={-1}>{title}</h1>
        <p>{description}</p>
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}
