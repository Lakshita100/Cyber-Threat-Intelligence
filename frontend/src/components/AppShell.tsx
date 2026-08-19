import { NavLink, Outlet } from "react-router-dom";
import TopBar from "./TopBar";

const NAV = [
  { to: "/dashboard", label: "Dashboard", icon: "▦" },
  { to: "/research", label: "Research & References", icon: "◉" },
  { to: "/threat-feed", label: "Threat Feed", icon: "≣" },
  { to: "/ioc-search", label: "IOC Search", icon: "⌕" },
  { to: "/threat-map", label: "Threat Map", icon: "◎" },
  { to: "/ai-insights", label: "AI Insights", icon: "✦" },
  { to: "/reports", label: "Reports", icon: "▤" },
  { to: "/knowledge", label: "Knowledge Base", icon: "◆" },
  { to: "/settings", label: "Settings", icon: "⚙" },
];

export default function AppShell() {
  return (
    <div className="shell">
      <aside className="sidebar">
        <div>
          <div className="brand">
            <span className="brand-mark">🛡️</span>
            <div>
              <div className="brand-name">OSINT CTI</div>
              <div className="brand-sub">Platform</div>
            </div>
          </div>
          <nav className="side-nav">
            {NAV.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
              >
                <span className="nav-icon">{item.icon}</span>
                {item.label}
              </NavLink>
            ))}
          </nav>
        </div>
      </aside>

      <div className="shell-main">
        <TopBar />
        <main className="main">
          <Outlet />
        </main>
      </div>
    </div>
  );
}