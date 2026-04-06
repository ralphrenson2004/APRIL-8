import React, { useState, useEffect, useCallback, useRef } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import UploadScan from "./UploadScan";
import ScanHistory from "./ScanHistory";
import { getScanHistory } from "../api/api";
import api from "../api/api";
import "../styles/Dashboard.css";

const computeStats = (scans) => {
  const total_scans  = scans.length;
  const apps_scanned = new Set(scans.map((s) => s.app_name).filter(Boolean)).size;
  let critical_vulns = 0, high_vulns = 0, medium_vulns = 0, low_vulns = 0;
  scans.forEach((s) => {
    if (s.summary?.severity_counts) {
      critical_vulns += s.summary.severity_counts.CRITICAL || 0;
      high_vulns     += s.summary.severity_counts.HIGH     || 0;
      medium_vulns   += s.summary.severity_counts.MEDIUM   || 0;
      low_vulns      += s.summary.severity_counts.LOW      || 0;
      return;
    }
    if (s.critical_count != null || s.high_count != null) {
      critical_vulns += s.critical_count || 0;
      high_vulns     += s.high_count     || 0;
      medium_vulns   += s.medium_count   || 0;
      low_vulns      += s.low_count      || 0;
      return;
    }
    const count = s.vulnerabilities_count || 0;
    const level = (s.risk_level || "").toUpperCase();
    if      (level === "CRITICAL") critical_vulns += count;
    else if (level === "HIGH")     high_vulns     += count;
    else if (level === "MEDIUM")   medium_vulns   += count;
    else                           low_vulns      += count;
  });
  return { total_scans, apps_scanned, critical_vulns, high_vulns, medium_vulns, low_vulns };
};

const RiskBadge = ({ level }) => {
  const l = (level || "").toUpperCase();
  let label, cls;
  if      (l === "CRITICAL") { label = "Critical"; cls = "critical"; }
  else if (l === "HIGH")     { label = "High";     cls = "high";     }
  else if (l === "MEDIUM")   { label = "Medium";   cls = "medium";   }
  else if (l === "LOW")      { label = "Low";      cls = "low";      }
  else                       { label = "Low";      cls = "low";      }
  return <span className={`risk-badge risk-badge--${cls}`}>{label}</span>;
};

const EyeIcon = ({ visible }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    {visible ? (
      <>
        <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
        <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
        <line x1="1" y1="1" x2="23" y2="23"/>
      </>
    ) : (
      <>
        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
        <circle cx="12" cy="12" r="3"/>
      </>
    )}
  </svg>
);

const pwInputStyle = {
  width: "100%",
  padding: "12px 44px 12px 14px",
  borderRadius: 10,
  border: "1.5px solid rgba(0, 255, 224, 0.18)",
  background: "#0d1117",
  color: "#F0F4FF",
  fontSize: 14,
  outline: "none",
  boxSizing: "border-box",
  fontFamily: "inherit",
};

export default function Dashboard({ user, onLogout, scanProps }) {
  const navigate = useNavigate();
  const location = useLocation();

  const isUploadPage  = location.pathname === "/upload";
  const isHistoryPage = location.pathname === "/history";

  const [stats,              setStats]              = useState(null);
  const [recent,             setRecent]             = useState([]);
  const [loading,            setLoading]            = useState(true);
  const [activeNav,          setActiveNav]          = useState("dashboard");
  const [showLogoutModal,    setShowLogoutModal]    = useState(false);
  const [showProfilePopup,   setShowProfilePopup]   = useState(false);
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [pwForm,             setPwForm]             = useState({ current: "", newPw: "", confirm: "" });
  const [pwError,            setPwError]            = useState("");
  const [pwSuccess,          setPwSuccess]          = useState("");
  const [pwLoading,          setPwLoading]          = useState(false);
  const [showCurrent,        setShowCurrent]        = useState(false);
  const [showNew,            setShowNew]            = useState(false);
  const [showConfirm,        setShowConfirm]        = useState(false);
  const hideTimer = useRef(null);

  const handleProfileEnter = () => { clearTimeout(hideTimer.current); setShowProfilePopup(true); };
  const handleProfileLeave = () => { hideTimer.current = setTimeout(() => setShowProfilePopup(false), 200); };

  const closePasswordModal = () => {
    setShowChangePassword(false);
    setPwError(""); setPwSuccess("");
    setPwForm({ current: "", newPw: "", confirm: "" });
    setShowCurrent(false); setShowNew(false); setShowConfirm(false);
  };

  useEffect(() => {
    if      (isUploadPage)  setActiveNav("upload");
    else if (isHistoryPage) setActiveNav("history");
    else                    setActiveNav("dashboard");
  }, [isUploadPage, isHistoryPage]);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const res = await getScanHistory();
      const scans = res?.data?.data || res?.data?.history || (Array.isArray(res?.data) ? res.data : []);
      setStats(computeStats(scans));
      setRecent(scans.slice(0, 5));
    } catch (e) {
      console.error("Dashboard load error:", e.message);
      setStats({ total_scans: 0, apps_scanned: 0, critical_vulns: 0, high_vulns: 0, medium_vulns: 0, low_vulns: 0 });
      setRecent([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadData(); }, [loadData]);
  useEffect(() => {
    if (!isUploadPage && !isHistoryPage) loadData();
  }, [isUploadPage, isHistoryPage, loadData]);

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPwError(""); setPwSuccess("");
    if (pwForm.newPw !== pwForm.confirm) { setPwError("New passwords do not match."); return; }
    if (pwForm.newPw.length < 8) { setPwError("New password must be at least 8 characters."); return; }
    setPwLoading(true);
    try {
      await api.post("/auth/change-password", {
        current_password: pwForm.current,
        password: pwForm.newPw,
        password_confirmation: pwForm.confirm,
      });
      setPwSuccess("Password changed successfully!");
      setPwForm({ current: "", newPw: "", confirm: "" });
      setTimeout(() => { closePasswordModal(); setShowProfilePopup(false); }, 2000);
    } catch (err) {
      setPwError(err.response?.data?.message || "Failed to change password.");
    } finally {
      setPwLoading(false);
    }
  };

  const navItems = [
    { id: "dashboard", label: "Dashboard"      },
    { id: "upload",    label: "Upload APK/IPA" },
    { id: "history",   label: "Scan History"   },
    ...(user?.role === "admin" ? [{ id: "admin", label: "Admin Panel" }] : []),
  ];

  const statCards = [
    { label: "Total Scans",    value: stats?.total_scans    || 0, color: "blue"   },
    { label: "Critical Vulns", value: stats?.critical_vulns || 0, color: "red"    },
    { label: "Apps Analysed",  value: stats?.apps_scanned   || 0, color: "purple" },
    { label: "Issues Found",   value: (stats?.high_vulns || 0) + (stats?.medium_vulns || 0), color: "orange" },
  ];

  const handleNavClick = (id) => {
    setActiveNav(id);
    if (id === "dashboard") navigate("/dashboard");
    if (id === "upload")    navigate("/upload");
    if (id === "history")   navigate("/history");
    if (id === "admin")     navigate("/admin");
  };

  const totalVulns =
    (stats?.critical_vulns || 0) + (stats?.high_vulns  || 0) +
    (stats?.medium_vulns   || 0) + (stats?.low_vulns   || 0);

  const vulnRows = [
    { label: "Critical", value: stats?.critical_vulns || 0, cls: "critical" },
    { label: "High",     value: stats?.high_vulns     || 0, cls: "high"     },
    { label: "Medium",   value: stats?.medium_vulns   || 0, cls: "medium"   },
    { label: "Low",      value: stats?.low_vulns      || 0, cls: "low"      },
  ];

  return (
    <div className="db-shell">

      {/* ── Logout Modal ── */}
      {showLogoutModal && (
        <div style={{
          position: "fixed", inset: 0,
          background: "rgba(0, 0, 0, 0.75)",
          backdropFilter: "blur(4px)",
          display: "flex", alignItems: "center", justifyContent: "center",
          zIndex: 9999
        }}
          onClick={() => setShowLogoutModal(false)}>
          <div style={{
            background: "#0f1117",
            borderRadius: 20,
            padding: "36px 32px",
            width: "100%",
            maxWidth: 380,
            boxShadow: "0 8px 40px rgba(0,0,0,0.6)",
            border: "1px solid rgba(255,255,255,0.08)",
            textAlign: "center",
          }}
            onClick={e => e.stopPropagation()}>
            <h2 style={{ color: "#F0F4FF", fontSize: 20, fontWeight: 800, marginBottom: 8 }}>Confirm Logout</h2>
            <p style={{ color: "#606878", fontSize: 14, marginBottom: 28 }}>Are you sure you want to log out of your account?</p>
            <div style={{ display: "flex", gap: 10 }}>
              <button onClick={() => setShowLogoutModal(false)}
                style={{
                  flex: 1, padding: "12px", borderRadius: 10,
                  border: "1.5px solid rgba(255,255,255,0.08)",
                  background: "transparent", color: "#a0aaba",
                  fontWeight: 700, fontSize: 14, cursor: "pointer", fontFamily: "inherit"
                }}>
                Cancel
              </button>
              <button onClick={() => { setShowLogoutModal(false); onLogout(); }}
                style={{
                  flex: 1, padding: "12px", borderRadius: 10, border: "none",
                  background: "linear-gradient(135deg, #00ffe0, #007aff)",
                  color: "#fff", fontWeight: 700, fontSize: 14, cursor: "pointer",
                  fontFamily: "inherit",
                }}>
                Logout
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Change Password Modal ── */}
      {showChangePassword && (
        <div style={{
          position: "fixed", inset: 0,
          background: "rgba(0,0,0,0.75)",
          backdropFilter: "blur(4px)",
          display: "flex", alignItems: "center", justifyContent: "center",
          zIndex: 9999
        }}
          onClick={closePasswordModal}>
          <div style={{
            background: "#0f1117",
            borderRadius: 20,
            padding: "36px 32px",
            width: "100%",
            maxWidth: 420,
            boxShadow: "0 8px 40px rgba(0,0,0,0.6)",
            border: "1px solid rgba(255,255,255,0.08)",
          }}
            onClick={e => e.stopPropagation()}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 24 }}>
              <div>
                <div style={{ fontSize: 17, fontWeight: 800, color: "#F0F4FF", letterSpacing: "-0.3px" }}>Change Password</div>
                <div style={{ fontSize: 12, color: "#606878", marginTop: 2 }}>Update your account password</div>
              </div>
              <button onClick={closePasswordModal}
                style={{
                  background: "#1a2233", border: "1px solid rgba(255,255,255,0.08)",
                  borderRadius: 8, width: 32, height: 32, cursor: "pointer",
                  color: "#a0aaba", fontSize: 16,
                  display: "flex", alignItems: "center", justifyContent: "center"
                }}>
                ✕
              </button>
            </div>
            <div style={{ height: 1, background: "rgba(255,255,255,0.06)", marginBottom: 22 }} />
            {pwError && (
              <div style={{
                background: "rgba(255,68,68,0.08)",
                border: "1px solid rgba(255,68,68,0.25)",
                borderRadius: 10, padding: "11px 14px",
                color: "#ff6b6b", fontSize: 13, fontWeight: 600, marginBottom: 18
              }}>
                {pwError}
              </div>
            )}
            {pwSuccess && (
              <div style={{
                background: "rgba(16,185,129,0.08)",
                border: "1px solid rgba(16,185,129,0.25)",
                borderRadius: 10, padding: "11px 14px",
                color: "#10b981", fontSize: 13, fontWeight: 600, marginBottom: 18
              }}>
                {pwSuccess}
              </div>
            )}
            <form onSubmit={handleChangePassword} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {[
                { label: "Current Password",    key: "current", show: showCurrent, toggle: () => setShowCurrent(!showCurrent), placeholder: "Enter current password" },
                { label: "New Password",         key: "newPw",   show: showNew,     toggle: () => setShowNew(!showNew),         placeholder: "At least 8 characters"  },
                { label: "Confirm New Password", key: "confirm", show: showConfirm, toggle: () => setShowConfirm(!showConfirm), placeholder: "Re-enter new password"   },
              ].map(({ label, key, show, toggle, placeholder }) => (
                <div key={key}>
                  <label style={{
                    fontSize: 10, fontWeight: 700, color: "#606878",
                    textTransform: "uppercase", letterSpacing: "0.8px",
                    display: "block", marginBottom: 7
                  }}>
                    {label} <span style={{ color: "#ff6b6b" }}>*</span>
                  </label>
                  <div style={{ position: "relative" }}>
                    <input
                      type={show ? "text" : "password"}
                      value={pwForm[key]}
                      onChange={e => setPwForm({ ...pwForm, [key]: e.target.value })}
                      required
                      placeholder={placeholder}
                      style={pwInputStyle}
                      onFocus={e => { e.target.style.borderColor = "rgba(0,255,224,0.40)"; e.target.style.boxShadow = "0 0 0 3px rgba(0,255,224,0.08)"; }}
                      onBlur={e => { e.target.style.borderColor = "rgba(0,255,224,0.18)"; e.target.style.boxShadow = "none"; }}
                    />
                    <button type="button" onClick={toggle}
                      style={{
                        position: "absolute", right: 12, top: "50%",
                        transform: "translateY(-50%)",
                        background: "none", border: "none", cursor: "pointer",
                        color: "#606878", display: "flex", alignItems: "center"
                      }}>
                      <EyeIcon visible={show} />
                    </button>
                  </div>
                  {key === "confirm" && pwForm.confirm && (
                    <p style={{ fontSize: 12, marginTop: 6, fontWeight: 600, color: pwForm.newPw === pwForm.confirm ? "#10b981" : "#ff6b6b" }}>
                      {pwForm.newPw === pwForm.confirm ? "Passwords match" : "Passwords do not match"}
                    </p>
                  )}
                </div>
              ))}
              <div style={{ display: "flex", gap: 10, marginTop: 4 }}>
                <button type="button" onClick={closePasswordModal}
                  style={{
                    flex: 1, padding: "12px", borderRadius: 10,
                    border: "1.5px solid rgba(255,255,255,0.08)",
                    background: "transparent", color: "#a0aaba",
                    fontWeight: 700, fontSize: 14, cursor: "pointer", fontFamily: "inherit"
                  }}>
                  Cancel
                </button>
                <button type="submit" disabled={pwLoading}
                  style={{
                    flex: 2, padding: "12px", borderRadius: 10, border: "none",
                    background: "linear-gradient(135deg, #00ffe0, #007aff)",
                    color: "#ffffff", fontWeight: 700, fontSize: 14,
                    cursor: pwLoading ? "not-allowed" : "pointer",
                    opacity: pwLoading ? 0.7 : 1,
                    fontFamily: "inherit",
                  }}>
                  {pwLoading ? "Saving..." : "Change Password"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ── Top Navbar ── */}
      <header className="db-topnav">
        <div className="db-topnav__brand">
          <span className="db-topnav__brand-name">VulnScanner</span>
        </div>

        <nav className="db-topnav__tabs">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={`db-topnav__tab ${activeNav === item.id ? "db-topnav__tab--active" : ""}`}
              onClick={() => handleNavClick(item.id)}
              type="button"
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="db-topnav__right">
          <div
            style={{ position: "relative" }}
            onMouseEnter={handleProfileEnter}
            onMouseLeave={handleProfileLeave}
          >
            {showProfilePopup && (
              <div style={{
                position: "absolute", top: "110%", right: 0,
                background: "#0f1117",
                border: "1px solid rgba(255,255,255,0.08)",
                borderRadius: 12, padding: "16px",
                zIndex: 9999, minWidth: 200,
                boxShadow: "0 8px 24px rgba(0,0,0,0.5)"
              }}>
                <p style={{ color: "#F0F4FF", fontWeight: 700, fontSize: 14, marginBottom: 2 }}>{user?.name}</p>
                <p style={{ color: "#606878", fontSize: 12, marginBottom: 12 }}>{user?.email}</p>
                <button
                  onClick={() => { setShowProfilePopup(false); setShowChangePassword(true); }}
                  style={{
                    width: "100%", padding: "9px", borderRadius: 8,
                    border: "1.5px solid rgba(0,255,224,0.18)",
                    background: "rgba(0,255,224,0.06)",
                    color: "#00ffe0", cursor: "pointer",
                    fontSize: 13, fontWeight: 700, fontFamily: "inherit"
                  }}>
                  Change Password
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* ── Main Content ── */}
      <main className="db-main">
        {isUploadPage ? (
          <UploadScan user={user} onScanComplete={loadData} scanProps={scanProps} />
        ) : isHistoryPage ? (
          <ScanHistory user={user} onHistoryChange={loadData} openScanId={location.state?.openScanId ?? null} />
        ) : (
          <>
            <div className="db-header">
              <div>
                <h1 className="db-header__title">Security Dashboard</h1>
                <p className="db-header__sub">Welcome back, {user?.name || "Analyst"}</p>
              </div>
              <button className="db-btn-primary" type="button" onClick={() => navigate("/upload")}>
                + New Scan
              </button>
            </div>

            <div className="db-stats">
              {statCards.map((card, i) => (
                <div key={i} className={`db-stat-card db-stat-card--${card.color}`}>
                  <div className="db-stat-card__info">
                    <span className="db-stat-card__value">{loading ? "—" : card.value}</span>
                    <span className="db-stat-card__label">{card.label}</span>
                  </div>
                </div>
              ))}
            </div>

            <div className="db-card">
              <div className="db-card__header">
                <h2 className="db-card__title">Vulnerability Summary</h2>
                <span style={{ fontSize: 11, color: "var(--text-3)" }}>
                  Based on {stats?.total_scans || 0} scan{stats?.total_scans !== 1 ? "s" : ""}
                </span>
              </div>
              <div className="db-vuln-summary">
                {vulnRows.map((item, i) => {
                  const pct = Math.min(100, (item.value / Math.max(1, totalVulns)) * 100);
                  return (
                    <div key={i} className="db-vuln-row">
                      <span className={`db-vuln-label db-vuln-label--${item.cls}`}>{item.label}</span>
                      <div className="db-vuln-bar-track">
                        <div className={`db-vuln-bar-fill db-vuln-bar-fill--${item.cls}`}
                          style={{ width: loading ? "0%" : `${pct}%`, transition: "width 0.5s ease" }} />
                      </div>
                      <span className="db-vuln-count">{loading ? "—" : item.value}</span>
                    </div>
                  );
                })}
                {!loading && totalVulns > 0 && (
                  <div className="db-vuln-row" style={{ marginTop: 8, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
                    <span className="db-vuln-label" style={{ color: "var(--text-3)" }}>Total</span>
                    <div className="db-vuln-bar-track" />
                    <span className="db-vuln-count" style={{ fontWeight: 700 }}>{totalVulns}</span>
                  </div>
                )}
              </div>
            </div>

            <div className="db-card">
              <div className="db-card__header">
                <h2 className="db-card__title">Recent Scans</h2>
                <button className="db-btn-ghost" type="button" onClick={() => navigate("/history")}>View All →</button>
              </div>
              <div className="db-table-wrap">
                <table className="db-table">
                  <thead>
                    <tr>
                      <th>Application</th>
                      <th>Risk Level</th>
                      <th>Vulnerabilities</th>
                      <th>Date</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loading ? (
                      <tr><td colSpan={5} className="db-table__empty">Loading...</td></tr>
                    ) : recent.length > 0 ? (
                      recent.map((scan) => (
                        <tr key={scan.id} className="db-table__row" style={{ cursor: "pointer" }}
                          onClick={() => navigate(`/history?scan_id=${scan.id}`)}>
                          <td>
                            <div className="db-app-name">
                              <span>{scan.app_name || "Unknown"}</span>
                            </div>
                          </td>
                          <td><RiskBadge level={scan.risk_level} /></td>
                          <td className="db-table__center">{scan.vulnerabilities_count ?? "—"}</td>
                          <td className="db-table__muted">
                            {scan.created_at
                              ? new Date(scan.created_at).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
                              : "—"}
                          </td>
                          <td>
                            <span className={`db-status db-status--${scan.status || "unknown"}`}>
                              {scan.status || "unknown"}
                            </span>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr><td colSpan={5} className="db-table__empty">No scans yet — upload your first APK or IPA to get started.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </main>
    </div>
  );
}