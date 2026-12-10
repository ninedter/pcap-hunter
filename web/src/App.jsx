// @ts-check
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { WarningCircle } from "@phosphor-icons/react";
import { shouldShowEgressPolicyNotice } from "./verdict.js";
import { buildRoutePath, defaultSubPage, getSection, parseRoute, splitTarget } from "./routes.js";
import { getTrafficViewTool } from "./trafficViews.js";
import { useWorkbench } from "./workbench.js";
import { EGRESS_POLICY_NOTICE_KEY } from "./lib/egress.js";
import { lastSubPage, rememberSubPage } from "./lib/lastSubPage.js";
import { Header, isPlainLeftClick, Sidebar } from "./components/AppShell.jsx";
import { ChunkErrorBoundary } from "./components/ChunkErrorBoundary.jsx";
import { Notice } from "./components/Notice.jsx";
import { SubPageNav } from "./components/SubPageNav.jsx";
import { clearLegacyPerspectives } from "./features/dashboard/processGraph/perspective.js";
import { AnalyzeScreen } from "./features/analyze/AnalyzeScreen.jsx";

const SCREEN_LOADERS = {
  findings: () => import("./features/findings/FindingsScreen.jsx"),
  dashboard: () => import("./features/dashboard/DashboardScreen.jsx"),
  visualizations: () => import("./features/visualizations/VisualizationsScreen.jsx"),
  investigate: () => import("./features/investigate/InvestigateScreen.jsx"),
  reports: () => import("./features/reports/ReportsScreen.jsx"),
  cases: () => import("./features/cases/CasesScreen.jsx"),
  settings: () => import("./features/settings/SettingsScreen.jsx"),
};

function createLazyScreens() {
  return {
    findings: lazy(SCREEN_LOADERS.findings),
    dashboard: lazy(SCREEN_LOADERS.dashboard),
    visualizations: lazy(SCREEN_LOADERS.visualizations),
    investigate: lazy(SCREEN_LOADERS.investigate),
    reports: lazy(SCREEN_LOADERS.reports),
    cases: lazy(SCREEN_LOADERS.cases),
    settings: lazy(SCREEN_LOADERS.settings),
  };
}

/**
 * Read the route from the address bar. A legacy, partial or unknown URL is replaced (never
 * pushed) with its canonical form, and the entry keeps its history.state pivots.
 */
function readRoute() {
  const { pathname, search, hash } = window.location;
  const state = window.history.state;
  const { section, subPage, redirect } = parseRoute(pathname, search, hash, state);
  if (redirect) window.history.replaceState(state, "", redirect);
  return { section, subPage, flowScope: state?.mapFlows ? JSON.stringify(state.mapFlows) : "" };
}

/** The address bar's path (with the query) and fragment, after any redirect. */
function shownAddress() {
  const { pathname, search, hash } = window.location;
  return { path: `${pathname}${search}`, hash };
}

/**
 * The history.state for a new entry in `section`. Moving within the section on screen keeps the
 * current entry's pivots (`mapFlows`, `trafficProtocol`, …), as the old in-page tabs did, and
 * `state` overrides them. `frameReturn` stays behind: it marks the current entry as the place
 * Back returns to. Another section starts from `state` alone, so no pivot leaks across sections.
 * @param {string} section
 * @param {Record<string, unknown>} state
 */
function entryState(section, state) {
  if (section !== parseRoute(window.location.pathname).section) return { ...state };
  const { frameReturn: _frameReturn, ...carried } = window.history.state || {};
  return { ...carried, ...state };
}

/**
 * Resolve a navigate target, "<section>" or "<section>/<sub-page>". A bare section opens the
 * sub-page last shown in this tab, or the section's first one.
 * @param {string} target
 */
function resolveTarget(target) {
  const { section, subPage } = splitTarget(target);
  const entry = getSection(section);
  if (!entry) return null;
  if (!entry.subPages.length) return { section, subPage: null };
  if (subPage === null) return { section, subPage: lastSubPage(section) ?? defaultSubPage(section) };
  return { section, subPage: entry.subPages.some((page) => page.id === subPage) ? subPage : defaultSubPage(section) };
}

/**
 * Moves keyboard focus to the new page's heading. It sits inside the screens' Suspense boundary,
 * so its effect runs only once a lazily loaded screen has rendered.
 * @param {{ request: number }} props
 */
function HeadingFocus({ request }) {
  useEffect(() => {
    if (!request) return;
    const heading = document.querySelector("#main-content h1");
    if (heading instanceof HTMLElement) heading.focus();
  }, [request]);
  return null;
}

export function App() {
  const workbench = useWorkbench();
  useEffect(clearLegacyPerspectives, []);
  const [egressNoticeDismissed, setEgressNoticeDismissed] = useState(() => {
    try { return window.localStorage.getItem(EGRESS_POLICY_NOTICE_KEY) === "dismissed"; } catch { return false; }
  });
  const dismissEgressNotice = () => {
    try { window.localStorage.setItem(EGRESS_POLICY_NOTICE_KEY, "dismissed"); } catch { /* storage may be unavailable */ }
    setEgressNoticeDismissed(true);
  };

  // `focusRequest` is 0 on the first render; each later route change gets a new number.
  // `mount` is the section screen's key and `mountScope` the map-flow scope that mount shows.
  const [route, setRoute] = useState(() => {
    const first = readRoute();
    return { ...first, focusRequest: 0, mount: 0, mountScope: first.flowScope };
  });
  const focusRequests = useRef(0);
  // The address the current route was read from, to tell a fragment-only move from a route change.
  const shown = useRef(shownAddress());
  const { section, subPage } = route;
  const [lazyScreens, setLazyScreens] = useState(createLazyScreens);
  // Settings sub-pages that need attention. Settings reports them while it is open and clears
  // them when it unmounts; the menu shows them only while Settings is the current section.
  const [settingsFlags, setSettingsFlags] = useState(() => /** @type {Set<string>} */ (new Set()));

  /** @param {boolean} [fromHistory] the address changed by itself (Back/Forward, a fragment), not by pushRoute */
  const showRoute = (fromHistory = false) => {
    const next = readRoute();
    const before = shown.current;
    shown.current = shownAddress();
    // Only the fragment moved (a `#x` link or a typed fragment, or Back/Forward across one): the
    // same page stays on screen, so focus stays where it is. A fragment link's new entry has no
    // state, yet it shows the page, and the scope, of the entry it was made from.
    const hashOnly = fromHistory && shown.current.path === before.path && shown.current.hash !== before.hash;
    const fragment = hashOnly && window.history.state == null;
    // The Dashboard moves focus to its own anchored view.
    const anchored = next.section === "dashboard" && Boolean(window.location.hash);
    const focusRequest = hashOnly || anchored ? 0 : ++focusRequests.current;
    // Within a section the screen stays mounted while the entry shows the scope the mount shows;
    // any other scope (a frame pivot, or Back/Forward across a cleared one) remounts it.
    // A new route object even for a fragment move: the Dashboard reads its anchor on render.
    setRoute((current) => {
      const keep = next.section === current.section && (fragment || next.flowScope === current.mountScope);
      return {
        ...next,
        focusRequest,
        mount: keep ? current.mount : current.mount + 1,
        mountScope: fragment ? current.mountScope : next.flowScope,
      };
    });
  };

  // Raw data's "clear" drops `mapFlows` from its entry in place; the mounted screen now shows no
  // scope, so later unscoped entries keep it mounted.
  const flowScopeCleared = () => setRoute((current) => ({ ...current, mountScope: "" }));

  useEffect(() => {
    const showHistoryRoute = () => showRoute(true);
    window.addEventListener("popstate", showHistoryRoute);
    return () => window.removeEventListener("popstate", showHistoryRoute);
  }, []);

  useEffect(() => {
    if (subPage) rememberSubPage(section, subPage);
  }, [section, subPage]);

  const retryCurrentScreen = () => {
    const loader = SCREEN_LOADERS[section];
    if (!loader) return;
    setLazyScreens((current) => ({ ...current, [section]: lazy(loader) }));
  };

  /**
   * @param {string} target
   * @param {Record<string, unknown>} state pivot keys for the new history entry
   * @param {string} hash a Dashboard anchor, without "#"
   */
  const pushRoute = (target, state, hash) => {
    const next = resolveTarget(target);
    if (!next) return;
    const path = `${buildRoutePath(next.section, next.subPage, window.location.search)}${hash ? `#${hash}` : ""}`;
    const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (path === current && !Object.keys(state).length) return;
    window.history.pushState(entryState(next.section, state), "", path);
    showRoute();
  };

  /** @param {string} target @param {Record<string, unknown>} [state] */
  const navigate = (target, state = {}) => pushRoute(target, state, "");

  /** @param {string} target a traffic view id from trafficViews.js */
  const openTrafficView = (target) => {
    const tool = getTrafficViewTool(target);
    if (tool) pushRoute(tool.route, {}, tool.route === "dashboard" ? tool.target : "");
  };

  const renderScreen = () => {
    const screenProps = { onNavigate: navigate, subPage, workbench };
    if (section === "analyze") return <AnalyzeScreen {...screenProps} />;
    if (section === "dashboard") {
      const DashboardScreen = lazyScreens.dashboard;
      return <DashboardScreen {...screenProps} />;
    }
    if (section === "visualizations") {
      const VisualizationsScreen = lazyScreens.visualizations;
      return <VisualizationsScreen {...screenProps} />;
    }
    if (section === "investigate") {
      const InvestigateScreen = lazyScreens.investigate;
      // Only a change of map-flow scope remounts Investigate; switching its sub-pages does not.
      return <InvestigateScreen key={route.mount} {...screenProps} onOpenTrafficView={openTrafficView} onFlowScopeCleared={flowScopeCleared} />;
    }
    if (section === "reports") {
      const ReportsScreen = lazyScreens.reports;
      return <ReportsScreen {...screenProps} />;
    }
    if (section === "cases") {
      const CasesScreen = lazyScreens.cases;
      return <CasesScreen {...screenProps} />;
    }
    if (section === "settings") {
      const SettingsScreen = lazyScreens.settings;
      // No key: one Settings instance across its sub-pages keeps the unsaved draft.
      return <SettingsScreen {...screenProps} onFlagsChange={setSettingsFlags} />;
    }
    const FindingsScreen = lazyScreens.findings;
    return <FindingsScreen {...screenProps} />;
  };

  return (
    <div className="app-shell">
      <a
        className="skip-link"
        href="#main-content"
        onClick={(event) => {
          // Focus main in place: a fragment entry would carry none of the page's pivots.
          const main = document.getElementById("main-content");
          if (!isPlainLeftClick(event) || !main) return;
          event.preventDefault();
          main.focus();
        }}
      >
        Skip to main content
      </a>
      <Header onNavigate={navigate} workbench={workbench} />
      <Sidebar
        route={{ section, subPage }}
        onNavigate={navigate}
        flags={section === "settings" ? settingsFlags : undefined}
        system={workbench.system}
        version={workbench.version}
      />
      <main className="main-content" id="main-content" tabIndex={-1}>
        <SubPageNav
          section={section}
          subPage={subPage}
          flags={section === "settings" ? settingsFlags : undefined}
          onNavigate={navigate}
        />
        {workbench.error && (
          <div className="global-error" role="alert">
            <WarningCircle size={19} aria-hidden="true" />
            <span>{workbench.error}</span>
            <button type="button" onClick={workbench.refresh}>Retry</button>
          </div>
        )}
        {shouldShowEgressPolicyNotice(workbench.config, egressNoticeDismissed) && (
          <Notice tone="warning" onClose={dismissEgressNotice}>
            Network egress now defaults to Offline for new runs. Your saved provider keys remain available, but OSINT, rDNS (PTR), and cloud AI reports will be skipped.{" "}
            <button type="button" className="text-button" onClick={() => { dismissEgressNotice(); navigate("settings/threat-intelligence"); }}>
              Choose a policy in Settings
            </button>
          </Notice>
        )}
        <ChunkErrorBoundary
          resetKey={section}
          title="This workspace could not be loaded"
          description="A lazy-loaded screen failed to load, which can happen if a tab stayed open across a deployment. Navigation and other screens remain usable."
          onRetry={retryCurrentScreen}
        >
          <Suspense fallback={<div className="panel" role="status">Loading workspace…</div>}>
            {renderScreen()}
            <HeadingFocus request={route.focusRequest} />
          </Suspense>
        </ChunkErrorBoundary>
      </main>
    </div>
  );
}
