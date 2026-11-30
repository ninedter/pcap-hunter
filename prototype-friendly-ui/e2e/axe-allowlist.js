/**
 * Serious or critical axe rules the production UI fails for reasons that
 * cannot be fixed without editing prototype-friendly-ui/src.
 * An entry without `target` ignores the whole rule. An entry with `target`
 * ignores only nodes whose axe target contains that selector.
 *
 * @type {Array<{id: string, reason: string, target?: string}>}
 */
export const AXE_ALLOWLIST = [
  {
    id: "color-contrast",
    reason:
      "Muted 10–11px labels are #8b96aa on white (about 3:1) and the active nav label is #ff2d35 on #fff7f7 (3.5:1). WCAG AA wants 4.5:1. Changing either color edits the workbench CSS.",
  },
  {
    id: "label",
    target: ".visually-hidden",
    reason:
      "The capture picker is a visually hidden file input opened by the drop-zone button, and it has no label. Adding aria-label would edit App.jsx.",
  },
];
