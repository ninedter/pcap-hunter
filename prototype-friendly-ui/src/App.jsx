// @ts-check
import { lazy, Suspense, useEffect, useState } from "react";
import { WarningCircle } from "@phosphor-icons/react";
import { shouldShowEgressPolicyNotice } from "./verdict.js";
import { buildDashboardViewRoute, buildScreenRoute, isCurrentRoute } from "./dashboardFilters.js";
import { getTrafficViewTool } from "./trafficViews.js";
import { useWorkbench } from "./workbench.js";
import { EGRESS_POLICY_NOTICE_KEY } from "./lib/egress.js";
import { Header, Sidebar } from "./components/AppShell.jsx";
import { Notice } from "./components/Notice.jsx";
import { AnalyzeScreen } from "./features/analyze/AnalyzeScreen.jsx";

const FindingsScreen = lazy(() => import("./features/findings/FindingsScreen.jsx"));
const DashboardScreen = lazy(() => import("./features/dashboard/DashboardScreen.jsx"));
const InvestigateScreen = lazy(() => import("./features/investigate/InvestigateScreen.jsx"));
const ReportsScreen = lazy(() => import("./features/reports/ReportsScreen.jsx"));
const CasesScreen = lazy(() => import("./features/cases/CasesScreen.jsx"));
const SettingsScreen = lazy(() => import("./features/settings/SettingsScreen.jsx"));

const VALID_SCREENS = ["analyze", "dashboard", "findings", "investigate", "reports", "cases", "settings"];

function pathScreen() {
  const candidate = window.location.pathname.split("/").filter(Boolean)[0] || "analyze";
  return VALID_SCREENS.includes(candidate) ? candidate : "analyze";
}

export function App() {
  const workbench = useWorkbench();
  const [egressNoticeDismissed, setEgressNoticeDismissed] = useState(() => {
    try { return window.localStorage.getItem(EGRESS_POLICY_NOTICE_KEY) === "dismissed"; } catch { return false; }
  });
  const dismissEgressNotice = () => {
    try { window.localStorage.setItem(EGRESS_POLICY_NOTICE_KEY, "dismissed"); } catch { /* storage may be unavailable */ }
    setEgressNoticeDismissed(true);
  };

  const [screen, setScreen] = useState(pathScreen);
  useEffect(() => {
    const onPopState = () => setScreen(pathScreen());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = (next, state = {}) => {
    if (!VALID_SCREENS.includes(next)) return;
    const nextPath = buildScreenRoute(next, window.location.search);
    if (!isCurrentRoute(window.location.pathname, window.location.search, nextPath) || Object.keys(state).length) {
      window.history.pushState({ screen: next, ...state }, "", nextPath);
    }
    setScreen(next);
  };

  const openTrafficView = (target) => {
    if (!getTrafficViewTool(target)) return;
    const nextPath = buildDashboardViewRoute(target, window.location.search);
    window.history.pushState({ screen: "dashboard", trafficView: target }, "", nextPath);
    setScreen("dashboard");
  };

  const renderScreen = () => {
    if (screen === "analyze") return <AnalyzeScreen onNavigate={navigate} workbench={workbench} />;
    if (screen === "dashboard") return <DashboardScreen onNavigate={navigate} workbench={workbench} />;
    if (screen === "investigate") return <InvestigateScreen workbench={workbench} onOpenTrafficView={openTrafficView} />;
    if (screen === "reports") return <ReportsScreen workbench={workbench} />;
    if (screen === "cases") return <CasesScreen onNavigate={navigate} workbench={workbench} />;
    if (screen === "settings") return <SettingsScreen workbench={workbench} />;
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
        <Suspense fallback={<div className="panel" role="status">Loading workspace…</div>}>
          {renderScreen()}
        </Suspense>
      </main>
    </div>
  );
}
