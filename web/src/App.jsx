// @ts-check
import { lazy, Suspense, useEffect, useState } from "react";
import { WarningCircle } from "@phosphor-icons/react";
import { shouldShowEgressPolicyNotice } from "./verdict.js";
import { buildDashboardViewRoute, buildScreenRoute, isCurrentRoute } from "./dashboardFilters.js";
import { getTrafficViewTool } from "./trafficViews.js";
import { useWorkbench } from "./workbench.js";
import { EGRESS_POLICY_NOTICE_KEY } from "./lib/egress.js";
import { Header, Sidebar } from "./components/AppShell.jsx";
import { ChunkErrorBoundary } from "./components/ChunkErrorBoundary.jsx";
import { Notice } from "./components/Notice.jsx";
import { clearLegacyPerspectives } from "./features/dashboard/processGraph/perspective.js";
import { AnalyzeScreen } from "./features/analyze/AnalyzeScreen.jsx";

const SCREEN_LOADERS = {
  findings: () => import("./features/findings/FindingsScreen.jsx"),
  dashboard: () => import("./features/dashboard/DashboardScreen.jsx"),
  investigate: () => import("./features/investigate/InvestigateScreen.jsx"),
  reports: () => import("./features/reports/ReportsScreen.jsx"),
  cases: () => import("./features/cases/CasesScreen.jsx"),
  settings: () => import("./features/settings/SettingsScreen.jsx"),
};

function createLazyScreens() {
  return {
    findings: lazy(SCREEN_LOADERS.findings),
    dashboard: lazy(SCREEN_LOADERS.dashboard),
    investigate: lazy(SCREEN_LOADERS.investigate),
    reports: lazy(SCREEN_LOADERS.reports),
    cases: lazy(SCREEN_LOADERS.cases),
    settings: lazy(SCREEN_LOADERS.settings),
  };
}

const VALID_SCREENS = ["analyze", "dashboard", "findings", "investigate", "reports", "cases", "settings"];

function pathScreen() {
  const candidate = window.location.pathname.split("/").filter(Boolean)[0] || "analyze";
  return VALID_SCREENS.includes(candidate) ? candidate : "analyze";
}

function currentRoute() {
  return { screen: pathScreen(), flowScope: JSON.stringify(window.history.state?.mapFlows || null) };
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

  const [route, setRoute] = useState(currentRoute);
  const { screen } = route;
  const [lazyScreens, setLazyScreens] = useState(createLazyScreens);
  useEffect(() => {
    const onPopState = () => setRoute(currentRoute());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const retryCurrentScreen = () => {
    const loader = SCREEN_LOADERS[screen];
    if (!loader) return;
    setLazyScreens((current) => ({ ...current, [screen]: lazy(loader) }));
  };

  const navigate = (next, state = {}) => {
    if (!VALID_SCREENS.includes(next)) return;
    const nextPath = buildScreenRoute(next, window.location.search);
    if (!isCurrentRoute(window.location.pathname, window.location.search, nextPath) || Object.keys(state).length) {
      window.history.pushState({ screen: next, ...state }, "", nextPath);
    }
    setRoute(currentRoute());
  };

  const openTrafficView = (target) => {
    if (!getTrafficViewTool(target)) return;
    const nextPath = buildDashboardViewRoute(target, window.location.search);
    window.history.pushState({ screen: "dashboard", trafficView: target }, "", nextPath);
    setRoute(currentRoute());
  };

  const renderScreen = () => {
    if (screen === "analyze") return <AnalyzeScreen onNavigate={navigate} workbench={workbench} />;
    if (screen === "dashboard") {
      const DashboardScreen = lazyScreens.dashboard;
      return <DashboardScreen onNavigate={navigate} workbench={workbench} />;
    }
    if (screen === "investigate") {
      const InvestigateScreen = lazyScreens.investigate;
      return <InvestigateScreen key={route.flowScope} onNavigate={navigate} workbench={workbench} onOpenTrafficView={openTrafficView} />;
    }
    if (screen === "reports") {
      const ReportsScreen = lazyScreens.reports;
      return <ReportsScreen workbench={workbench} />;
    }
    if (screen === "cases") {
      const CasesScreen = lazyScreens.cases;
      return <CasesScreen onNavigate={navigate} workbench={workbench} />;
    }
    if (screen === "settings") {
      const SettingsScreen = lazyScreens.settings;
      return <SettingsScreen workbench={workbench} />;
    }
    const FindingsScreen = lazyScreens.findings;
    return <FindingsScreen onNavigate={navigate} workbench={workbench} />;
  };

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <Header onNavigate={navigate} workbench={workbench} />
      <Sidebar active={screen} onChange={navigate} system={workbench.system} version={workbench.version} />
      <main className="main-content" id="main-content" tabIndex={-1}>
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
            <button type="button" className="text-button" onClick={() => { dismissEgressNotice(); navigate("settings"); }}>
              Choose a policy in Settings
            </button>
          </Notice>
        )}
        <ChunkErrorBoundary
          resetKey={screen}
          title="This workspace could not be loaded"
          description="A lazy-loaded screen failed to load, which can happen if a tab stayed open across a deployment. Navigation and other screens remain usable."
          onRetry={retryCurrentScreen}
        >
          <Suspense fallback={<div className="panel" role="status">Loading workspace…</div>}>
            {renderScreen()}
          </Suspense>
        </ChunkErrorBoundary>
      </main>
    </div>
  );
}
