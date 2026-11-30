// @ts-check

/**
 * Trigger a browser download for a text or JSON payload.
 *
 * @param {string} filename
 * @param {string} content
 * @param {string} [type]
 */
export function downloadText(filename, content, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}
