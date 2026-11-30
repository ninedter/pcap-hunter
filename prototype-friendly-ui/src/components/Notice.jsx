// @ts-check
import { CheckCircle, Warning, X } from "@phosphor-icons/react";

export function Notice({ children, onClose = undefined, tone = "success" }) {
  const warning = tone === "warning";
  return (
    <div className={warning ? "notice warning" : "notice"} role={warning ? "alert" : "status"}>
      {warning ? <Warning size={20} weight="fill" aria-hidden="true" /> : <CheckCircle size={20} weight="fill" aria-hidden="true" />}
      <span>{children}</span>
      {onClose && (
        <button type="button" onClick={onClose} aria-label="Dismiss notice">
          <X size={17} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
