### Phase 3 — package "frontend structure, performance and a11y" (FE plan items)

The React workbench is `prototype-friendly-ui/` (React 19 + Vite; `App.jsx` ~1,200 lines with dozens of `useState`).
1. Split `App.jsx` by feature folder (`src/features/{analyze,dashboard,findings,investigate,reports,cases,settings}/…`,
   shared `src/components/`, `src/lib/`), one screen at a time with commits per screen; preserve behaviour and the typed
   UI contract (`npm run typecheck:ui` must keep checking the fetch boundary; extend `// @ts-check` to the new modules
   where cheap).
2. Lazy-load Dashboard and the map (`React.lazy` + `Suspense`) so recharts/map code leaves the initial bundle; report
   bundle sizes before/after from `npm run build:web` output.
3. a11y quick wins: honour `prefers-reduced-motion`, use `<dialog>` for modals with focus management, keyboard-operable
   tabs (roving tabindex, arrow keys, `aria-selected`), visible focus styles, labelled form controls.
4. Fix stale UI copy flagged by earlier phases: Settings → Data & retention text must match the Phase 1 retention TTLs
   (case/capture/carved TTLs; `PCAP_HUNTER_PRESERVE_SAVED_DATA` preserves saved cases), egress policy texts consistent.
5. Keep `npm run build`, `npm run test:ui`, `npm run typecheck:ui` green; add/adjust `tests/*.test.mjs` for moved logic.
**You own:** `prototype-friendly-ui/src/**`, `prototype-friendly-ui/tests/**`, `prototype-friendly-ui/index.html`,
vite config. **Do not edit:** `prototype-friendly-ui/package.json`/lock (another agent adds test tooling), Python code,
docs. (No dependency changes — if you truly need one, report it.)
