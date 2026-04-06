import React, { useEffect, useState, useRef } from "react";
import { useNavigate } from "react-router-dom";
import "../styles/AdminDashboard.css";
import { getAdminStats } from "../../api/api";

const POLL_INTERVAL = 5000;

function AdminDashboard({ user }) {
  const navigate = useNavigate();
  const [stats, setStats] = useState({ total_users: 0, total_scans: 0, critical_scans: 0, total_vulnerabilities: 0 });
  const [loading, setLoading]         = useState(true);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [currentTime, setCurrentTime] = useState(new Date());
  const pollRef = useRef(null);

  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000);
    loadStats();
    pollRef.current = setInterval(loadStats, POLL_INTERVAL);
    return () => { clearInterval(timer); clearInterval(pollRef.current); };
  }, []);

  const loadStats = async () => {
    try {
      const res = await getAdminStats();
      const d = res?.data || {};
      setStats({
        total_users:           d.total_users           ?? 0,
        total_scans:           d.total_scans           ?? 0,
        critical_scans:        d.critical_scans        ?? 0,
        total_vulnerabilities: d.total_vulnerabilities ?? 0,
      });
      setLastUpdated(new Date());
    } catch (e) { console.error(e); }
    finally { setLoading(false); }
  };

  const pad = (n) => String(n).padStart(2, "0");
  const timeStr = `${pad(currentTime.getHours())}:${pad(currentTime.getMinutes())}:${pad(currentTime.getSeconds())}`;
  const dateStr = currentTime.toLocaleDateString("en-US", { weekday: "short", month: "short", day: "2-digit", year: "numeric" }).toUpperCase();

  const navItems = [
    { icon: "⬆", label: "Upload APK/IPA", desc: "Submit app for scanning",        color: "blue",   href: "/admin/upload"  },
    { icon: "◷", label: "Scan History",   desc: "View all past scans",            color: "green",  href: "/admin/history" },
    { icon: "◎", label: "View Results",   desc: "Detailed vulnerability reports", color: "orange", href: "/admin/results" },
    { icon: "◈", label: "Manage Users",   desc: "View all user accounts",         color: "red",    href: "/admin/users"   },
  ];

  const successRate = stats.total_scans > 0
    ? Math.round(((stats.total_scans - stats.critical_scans) / stats.total_scans) * 100)
    : 0;
  const avgVulns = stats.total_scans > 0
    ? (stats.total_vulnerabilities / stats.total_scans).toFixed(1)
    : "0.0";

  // ✅ FIX #5: Removed the entire inline change-password modal + all its state.
  // AdminLayout already provides a change-password modal accessible via the profile
  // popup in the sidebar. Having two modals caused conflicts when Dashboard is mounted
  // inside AdminLayout via <Outlet>. Use AdminLayout's modal exclusively.

  return (
    <div className="dashboard-page">
      <div className="dashboard-stats">
        <div className="stat-card accent-blue" onClick={() => navigate("/admin/users")} style={{ cursor: "pointer" }}>
          <div className="stat-card-bg" />
          <div className="stat-card-top"><span className="stat-label">Total Users</span><div className="stat-icon blue">◈</div></div>
          <div className="stat-value">{loading ? <span className="skeleton">——</span> : stats.total_users}</div>
          <div className="stat-footer"><span className="stat-trend up">↗ View all users →</span></div>
        </div>
        <div className="stat-card accent-cyan">
          <div className="stat-card-bg" />
          <div className="stat-card-top"><span className="stat-label">Total Scans</span><div className="stat-icon cyan">⬡</div></div>
          <div className="stat-value">{loading ? <span className="skeleton">——</span> : stats.total_scans}</div>
          <div className="stat-footer"><span className="stat-trend">▲ Completed analyses</span></div>
        </div>
        <div className="stat-card accent-red">
          <div className="stat-card-bg" />
          <div className="stat-card-top"><span className="stat-label">Critical Issues</span><div className="stat-icon red">☠</div></div>
          <div className="stat-value danger">{loading ? <span className="skeleton">——</span> : stats.critical_scans}</div>
          <div className="stat-footer"><span className="stat-trend warn">⚠ Requires immediate attention</span></div>
        </div>
        <div className="stat-card accent-orange">
          <div className="stat-card-bg" />
          <div className="stat-card-top"><span className="stat-label">Total Vulnerabilities</span><div className="stat-icon orange">⬡</div></div>
          <div className="stat-value">{loading ? <span className="skeleton">——</span> : stats.total_vulnerabilities}</div>
          <div className="stat-footer"><span className="stat-trend">▲ Across all scans</span></div>
        </div>
      </div>

      <div className="dashboard-lower">
        <div className="db-panel">
          <div className="db-panel-head">
            <div><h2>System Summary</h2><p>Live statistics across all users</p></div>
            <span className="db-panel-tag green">● LIVE</span>
          </div>
          <div className="summary-body">
            <div className="summary-row">
              <span className="summary-label">SCAN SUCCESS RATE</span>
              <div className="summary-bar-wrap">
                <div className="summary-bar">
                  <div className="summary-bar-fill green" style={{ width: `${successRate}%` }} />
                </div>
                <span className="summary-val">{successRate}%</span>
              </div>
            </div>
            <div className="summary-row"><span className="summary-label">CRITICAL SEVERITY</span><span className="badge red">● CRITICAL — {stats.critical_scans}</span></div>
            <div className="summary-row"><span className="summary-label">AVG VULNS / SCAN</span><span className="summary-val mono">{avgVulns}</span></div>
            <div className="summary-row"><span className="summary-label">REGISTERED USERS</span><span className="summary-val mono">{stats.total_users}</span></div>
            <div className="summary-row"><span className="summary-label">ENGINE STATUS</span><span className="badge green">● OPERATIONAL</span></div>
            <div className="summary-row"><span className="summary-label">TOTAL FINDINGS</span><span className="badge orange">⚠ {stats.total_vulnerabilities} ISSUES</span></div>
          </div>
        </div>
        <div className="db-panel">
          <div className="db-panel-head"><div><h2>Quick Navigation</h2><p>Jump to any section</p></div></div>
          <div className="quick-actions">
            {navItems.map((item) => (
              <a key={item.label} href={item.href} className={`action-item action-item--${item.color}`}>
                <div className={`action-icon ${item.color}`}>{item.icon}</div>
                <div className="action-text"><strong>{item.label}</strong><span>{item.desc}</span></div>
                <span className="action-arrow">→</span>
              </a>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default React.memo(AdminDashboard);