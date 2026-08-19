import { useState, useEffect } from "react";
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
  const [darkMode, setDarkMode] = useState(true);

  useEffect(() => {
    if (darkMode) {
      document.body.classList.remove("light-theme");
    } else {
      document.body.classList.add("light-theme");
    }
  }, [darkMode]);

  return (
    <div className="shell">
      <aside className="sidebar flex flex-col justify-between">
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

        {/* BOTTOM DARK MODE TOGGLE */}
        <div className="sidebar-bottom p-3 border-t border-border">
          <button
            className="theme-toggle-btn w-full btn-secondary text-xs flex items-center justify-center gap-2 py-2 rounded"
            onClick={() => setDarkMode((prev) => !prev)}
          >
            <span>{darkMode ? "🌙 Dark Mode" : "☀️ Light Mode"}</span>
          </button>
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