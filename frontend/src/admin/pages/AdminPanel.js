import React, { useState, useEffect, useRef } from "react";
import api from "../../api/api";
import "../styles/AdminDashboard.css";

const POLL_INTERVAL = 3000;

const PROCESSING_STATUSES = new Set([
  "pending", "queued", "uploading", "processing",
  "uploaded", "running", "scanning",
]);

export default function AdminPanel() {
  const pollRef = useRef(null);

  const [stats, setStats] = useState({
    completed:             0,
    processing:            0,
    critical_risk:         0,
    high_risk:             0,
    total_vulnerabilities: 0,
  });

  const [activeScans, setActiveScans] = useState([]);
  const [recentScans, setRecentScans] = useState([]);
  const [loading, setLoading]         = useState(true);

  // ── Fetch stats + scans ───────────────────────────────────────────
  const fetchData = async () => {
    try {
      const [statsRes, scansRes] = await Promise.all([
        api.get("/admin/stats"),
        api.get("/admin/scans"),
      ]);

      const allScans = scansRes?.data?.data ?? scansRes?.data ?? [];

      const active    = allScans.filter(s =>  PROCESSING_STATUSES.has((s.status || "").toLowerCase()));
      const completed = allScans.filter(s => !PROCESSING_STATUSES.has((s.status || "").toLowerCase()));

      const d = statsRes?.data ?? {};

      setStats({
        completed:             d.completed_scans        ?? completed.length,
        processing:            active.length,               // always live from scan list
        // ✅ Fixed: backend returns 'critical_scans' and 'high_scans'
        //    (also aliased as 'critical_risk_scans' / 'high_risk_scans' in AdminController)
        critical_risk:         d.critical_scans         ?? d.critical_risk_scans  ?? 0,
        high_risk:             d.high_scans             ?? d.high_risk_scans      ?? 0,
        total_vulnerabilities: d.total_vulnerabilities  ?? 0,
      });

      setActiveScans(active);
      setRecentScans(completed.slice(0, 10));
      setLoading(false);
    } catch (err) {
      console.error("Admin poll error:", err);
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    pollRef.current = setInterval(fetchData, POLL_INTERVAL);
    return () => clearInterval(pollRef.current);
  }, []);

  // ── Helpers ────────────────────────────────────────────────────────
  const riskBadge = (level) => {
    const map = { CRITICAL: "badgeCritical", HIGH: "badgeHigh", MEDIUM: "badgeMedium", LOW: "badgeLow" };
    return <span className={`riskBadge ${map[level] ?? "badgeLow"}`}>{level}</span>;
  };

  const statusBadge = (status) => {
    const s = (status || "").toLowerCase();
    if (PROCESSING_STATUSES.has(s)) return <span className="statusBadge statusProcessing">⏳ {status}</span>;
    if (s === "completed")          return <span className="statusBadge statusCompleted">✅ Completed</span>;
    if (s === "failed")             return <span className="statusBadge statusFailed">❌ Failed</span>;
    return <span className="statusBadge">{status}</span>;
  };

  const timeAgo = (dateStr) => {
    if (!dateStr) return "—";
    const diff = Math.floor((Date.now() - new Date(dateStr)) / 1000);
    if (diff < 60)   return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    return `${Math.floor(diff / 3600)}h ago`;
  };

  if (loading) {
    return (
      <div className="adminPage">
        <div className="adminLoading">Loading dashboard…</div>
      </div>
    );
  }

  return (
    <div className="adminPage">
      <div className="adminHeader">
        <div>
          <p className="adminBreadcrumb">VULNERABILITY INTELLIGENCE</p>
          <h1 className="adminTitle">SCAN RESULTS</h1>
          <p className="adminSub">
            Aggregated vulnerability data across all users and applications
            &nbsp;
            <span className="liveDot" />
            <span className="liveLabel">LIVE · {new Date().toLocaleTimeString()}</span>
          </p>
        </div>
      </div>

      {/* ── Stats Cards ── */}
      <div className="statsGrid">
        <div className="statCard">
          <div className="statLabel">COMPLETED SCANS</div>
          <div className="statValue">{stats.completed}</div>
          <div className="statSub">All time</div>
        </div>

        <div className={`statCard ${stats.processing > 0 ? "statCardActive" : ""}`}>
          <div className="statLabel">PROCESSING</div>
          <div className={`statValue ${stats.processing > 0 ? "statValueActive" : ""}`}>
            {stats.processing}
          </div>
          <div className="statSub">
            {stats.processing > 0
              ? `${stats.processing} scan${stats.processing > 1 ? "s" : ""} in progress`
              : "In progress"}
          </div>
        </div>

        <div className="statCard statCardCritical">
          <div className="statLabel">CRITICAL RISK</div>
          <div className="statValue statValueCritical">{stats.critical_risk}</div>
          <div className="statSub">Immediate action required</div>
        </div>

        <div className="statCard">
          <div className="statLabel">HIGH RISK</div>
          <div className="statValue">{stats.high_risk}</div>
          <div className="statSub">Needs attention</div>
        </div>

        <div className="statCard">
          <div className="statLabel">TOTAL VULNERABILITIES</div>
          <div className="statValue">{stats.total_vulnerabilities}</div>
          <div className="statSub">Across all applications</div>
        </div>
      </div>

      {/* ── Active / Live Scans ── */}
      {activeScans.length > 0 && (
        <div className="adminSection">
          <div className="sectionHeader">
            <h2 className="sectionTitle">
              <span className="liveDot" /> Live Scans
              <span className="sectionCount">{activeScans.length}</span>
            </h2>
          </div>
          <div className="liveScansGrid">
            {activeScans.map((scan) => (
              <div key={scan.id} className="liveScanCard">
                <div className="liveScanTop">
                  <span className="liveScanIcon">
                    {(scan.filename || "").toLowerCase().endsWith(".ipa") ? "🍎" : "🤖"}
                  </span>
                  <div className="liveScanInfo">
                    <div className="liveScanName">{scan.filename || scan.app_name}</div>
                    <div className="liveScanMeta">
                      Scan #{scan.id} · {scan.user?.name ?? "Unknown User"}
                    </div>
                  </div>
                  <div className="liveScanPulse">
                    <span className="liveDot" />
                    <span className="liveText">LIVE</span>
                  </div>
                </div>
                <div className="liveScanStatus">
                  {statusBadge(scan.status)}
                  <span className="liveScanTime">{timeAgo(scan.created_at)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Completed Scans Table ── */}
      <div className="adminSection">
        <div className="sectionHeader">
          <h2 className="sectionTitle">
            Completed Results
            <span className="sectionCount">{recentScans.length}</span>
          </h2>
        </div>
        <div className="adminTable">
          <table>
            <thead>
              <tr>
                <th>APPLICATION</th>
                <th>ANALYST</th>
                <th>RISK LEVEL</th>
                <th>SCORE</th>
                <th>VULNS</th>
                <th>COMPLETED</th>
              </tr>
            </thead>
            <tbody>
              {recentScans.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: "24px", color: "#64748b" }}>
                    No completed scans yet
                  </td>
                </tr>
              ) : (
                recentScans.map((scan) => (
                  <tr key={scan.id}>
                    <td>
                      <div className="appCell">
                        <span className="appIcon">
                          {(scan.filename || "").toLowerCase().endsWith(".ipa") ? "🍎" : "🤖"}
                        </span>
                        <div>
                          <div className="appName">{scan.filename || scan.app_name}</div>
                          <div className="appId">
                            #{scan.id} {scan.user?.name ? `· ${scan.user.name}` : ""}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td>{scan.user?.name ?? "—"}</td>
                    <td>{riskBadge(scan.risk_level ?? "LOW")}</td>
                    <td>{scan.risk_score ?? "—"}</td>
                    <td>{scan.total_vulnerabilities ?? scan.vulnerabilities_count ?? 0}</td>
                    <td>{timeAgo(scan.updated_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}