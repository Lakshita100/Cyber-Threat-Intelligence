import { createHashRouter, Navigate, RouterProvider } from "react-router-dom";
import AppShell from "./components/AppShell";
import DashboardPage from "./pages/DashboardPage";
import ThreatFeedPage from "./pages/ThreatFeedPage";
import IocSearchPage from "./pages/IocSearchPage";
import IocDetailPage from "./pages/IocDetailPage";
import GraphPage from "./pages/GraphPage";
import ThreatMapPage from "./pages/ThreatMapPage";
import AiInsightsPage from "./pages/AiInsightsPage";
import ReportsPage from "./pages/ReportsPage";
import KnowledgePage from "./pages/KnowledgePage";
import ResearchPage from "./pages/ResearchPage";
import AlertsPage from "./pages/AlertsPage";
import CasesPage from "./pages/CasesPage";
import InvestigationsPage from "./pages/InvestigationsPage";
import SettingsPage from "./pages/SettingsPage";
import FindingsPage from "./pages/FindingsPage";
import ThreatStoryDetailPage from "./pages/ThreatStoryDetailPage";
import ThreatDNAWorkspace from "./pages/ThreatDNAWorkspace";

const router = createHashRouter([
  {
    path: "/",
    element: <AppShell />,
    children: [
      { index: true, element: <Navigate to="/dashboard" replace /> },
      { path: "dashboard", element: <DashboardPage /> },
      { path: "threat-feed", element: <ThreatFeedPage /> },
      { path: "ioc-search", element: <IocSearchPage /> },
      { path: "ioc/:type/:value", element: <IocDetailPage /> },
      { path: "graph", element: <GraphPage /> },
      { path: "graph/:type/:id", element: <GraphPage /> },
      { path: "threat-map", element: <ThreatMapPage /> },
      { path: "ai-insights", element: <AiInsightsPage /> },
      { path: "reports", element: <ReportsPage /> },
      { path: "knowledge", element: <KnowledgePage /> },
      { path: "knowledge/:id", element: <KnowledgePage /> },
      { path: "research", element: <ResearchPage /> },
      { path: "alerts", element: <AlertsPage /> },
      { path: "cases", element: <CasesPage /> },
      { path: "investigations", element: <InvestigationsPage /> },
      { path: "threat-stories", element: <Navigate to="/threat-feed" replace /> },
      { path: "threat-stories/:id", element: <ThreatStoryDetailPage /> },
      { path: "investigation/:id", element: <ThreatDNAWorkspace /> },
      { path: "settings", element: <SettingsPage /> },
      { path: "findings", element: <FindingsPage /> },
    ],
  },
]);

export default function App() {
  return <RouterProvider router={router} />;
}