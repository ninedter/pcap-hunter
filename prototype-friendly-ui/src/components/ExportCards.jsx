// @ts-check
import { DownloadSimple, FileArrowDown } from "@phosphor-icons/react";

export function ExportCards({ items }) {
  return (
    <div className="export-grid">
      {items.map((item) => (
        <article className="panel export-card" key={item.title}>
          <span aria-hidden="true"><FileArrowDown size={25} weight="duotone" /></span>
          <div>
            <h2>{item.title}</h2>
            <p>{item.copy}</p>
          </div>
          <button type="button" className="button secondary" onClick={item.action}>
            {item.label || "Download"}
            <DownloadSimple size={16} aria-hidden="true" />
          </button>
        </article>
      ))}
    </div>
  );
}
