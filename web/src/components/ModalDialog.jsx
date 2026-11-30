// @ts-check
import { useEffect, useRef } from "react";

/**
 * Accessible modal backed by the native <dialog> element.
 *
 * Uses showModal() for top-layer presentation, inert background, and native
 * Escape/cancel support, while restoring focus to the triggering element on close.
 */
export function ModalDialog({ labelledBy, className = "", onClose, children }) {
  const dialogRef = useRef(/** @type {HTMLDialogElement | null} */ (null));
  const surfaceRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    const dialog = dialogRef.current;
    const opener = document.activeElement;
    if (dialog) {
      if (typeof dialog.showModal === "function") {
        if (!dialog.open) dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
      surfaceRef.current?.focus();
    }
    const onKeyDown = (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        closeRef.current?.();
      }
    };
    // Fallback for test environments (e.g. jsdom) that do not fire native dialog `cancel`.
    const needsFallbackEscape = !dialog || typeof dialog.showModal !== "function";
    if (needsFallbackEscape) window.addEventListener("keydown", onKeyDown);
    return () => {
      if (needsFallbackEscape) window.removeEventListener("keydown", onKeyDown);
      if (dialog?.open && typeof dialog.close === "function") dialog.close();
      if (opener instanceof HTMLElement && document.contains(opener)) opener.focus();
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      className="native-modal"
      aria-labelledby={labelledBy}
      aria-modal="true"
      onCancel={(event) => {
        event.preventDefault();
        onClose?.();
      }}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose?.();
      }}
    >
      <div className={`settings-modal ${className}`.trim()} tabIndex={-1} ref={surfaceRef}>
        {children}
      </div>
    </dialog>
  );
}
