import React, { useState, useEffect, useRef } from "react";
import { Outlet, useNavigate, useLocation } from "react-router-dom";
import "../styles/AdminLayout.css";
import api from "../../api/api";

function AdminLayout({ user, onLogout, scanProps }) {
  const navigate = useNavigate();
  const { pathname } = useLocation();

  const [logoutModal,        setLogoutModal]        = useState(false);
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

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPwError(""); setPwSuccess("");
    if (pwForm.newPw !== pwForm.confirm) { setPwError("New passwords do not match."); return; }
    if (pwForm.newPw.length < 8) { setPwError("Password must be at least 8 characters."); return; }
    setPwLoading(true);
    try {
      await api.post("/auth/change-password", {
        current_password:      pwForm.current,
        password:              pwForm.newPw,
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

  const nav = [
    { path: "/admin/dashboard", label: "Dashboard"   },
    { path: "/admin/users",     label: "Users"        },
    { path: "/admin/history",   label: "Scan History" },
    { path: "/admin/results",   label: "Results"      },
  ];

  const isActive = (path) => {
    if (path === "/admin/users") return pathname.startsWith("/admin/users");
    return pathname === path;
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

  return (
    <div className="admin-shell">

      {logoutModal && (
        <div className="modal-overlay" onClick={() => setLogoutModal(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-icon">⏻</div>
            <h2 className="modal-title">Logout?</h2>
            <p className="modal-message">Are you sure you want to logout from the admin console?</p>
            <div className="modal-actions">
              <button className="btn-modal-cancel" onClick={() => setLogoutModal(false)}>Cancel</button>
              <button className="btn-modal-delete" onClick={() => { setLogoutModal(false); onLogout(); }}>Yes, Logout</button>
            </div>
          </div>
        </div>
      )}

      {showChangePassword && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(11,32,69,0.45)", backdropFilter: "blur(4px)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 9999 }}
          onClick={closePasswordModal}>
          <div style={{ background: "#ffffff", borderRadius: 20, padding: "36px 32px", width: "100%", maxWidth: 420, boxShadow: "0 8px 40px rgba(15,40,120,0.18)", border: "1px solid #e2eaff" }}
            onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 24 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div style={{ width: 38, height: 38, borderRadius: 10, background: "#eef3ff", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 18 }}>🔑</div>
                <div>
                  <div style={{ fontSize: 17, fontWeight: 800, color: "#0b2045" }}>Change Password</div>
                  <div style={{ fontSize: 12, color: "#7a8cb0", marginTop: 1 }}>Update your account password</div>
                </div>
              </div>
              <button onClick={closePasswordModal} style={{ background: "#f4f7ff", border: "none", borderRadius: 8, width: 32, height: 32, cursor: "pointer", color: "#5a6a90", fontSize: 16, display: "flex", alignItems: "center", justifyContent: "center" }}>✕</button>
            </div>
            <div style={{ height: 1, background: "#e8eeff", marginBottom: 22 }} />
            {pwError && <div style={{ background: "#fff0f0", border: "1px solid #ffc5c5", borderRadius: 10, padding: "11px 14px", color: "#b00020", fontSize: 13, fontWeight: 600, marginBottom: 18 }}>⚠️ {pwError}</div>}
            {pwSuccess && <div style={{ background: "#f0fff6", border: "1px solid #a3f0c0", borderRadius: 10, padding: "11px 14px", color: "#0a6e36", fontSize: 13, fontWeight: 600, marginBottom: 18 }}>✅ {pwSuccess}</div>}
            <form onSubmit={handleChangePassword} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {[
                { label: "Current Password",    key: "current", show: showCurrent, toggle: () => setShowCurrent(!showCurrent), placeholder: "Enter current password" },
                { label: "New Password",         key: "newPw",   show: showNew,     toggle: () => setShowNew(!showNew),         placeholder: "At least 8 characters"  },
                { label: "Confirm New Password", key: "confirm", show: showConfirm, toggle: () => setShowConfirm(!showConfirm), placeholder: "Re-enter new password"   },
              ].map(({ label, key, show, toggle, placeholder }) => (
                <div key={key}>
                  <label style={{ fontSize: 12, fontWeight: 700, color: "#1e40af", textTransform: "uppercase", letterSpacing: "0.5px", display: "block", marginBottom: 7 }}>
                    {label} <span style={{ color: "#ef4444" }}>*</span>
                  </label>
                  <div style={{ position: "relative" }}>
                    <input type={show ? "text" : "password"} value={pwForm[key]}
                      onChange={(e) => setPwForm({ ...pwForm, [key]: e.target.value })} required
                      placeholder={placeholder}
                      style={{ width: "100%", padding: "12px 44px 12px 14px", borderRadius: 10, border: "2px solid #e0e7ff", background: "#fafbff", color: "#0b2045", fontSize: 14, outline: "none", boxSizing: "border-box", fontFamily: "inherit" }}
                      onFocus={e => e.target.style.borderColor = "#3b82f6"} onBlur={e => e.target.style.borderColor = "#e0e7ff"} />
                    <button type="button" onClick={toggle}
                      style={{ position: "absolute", right: 12, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", cursor: "pointer", color: "#94a3b8", display: "flex", alignItems: "center" }}>
                      <EyeIcon visible={show} />
                    </button>
                  </div>
                  {key === "confirm" && pwForm.confirm && (
                    <p style={{ fontSize: 12, marginTop: 6, color: pwForm.newPw === pwForm.confirm ? "#0a6e36" : "#b00020", fontWeight: 600 }}>
                      {pwForm.newPw === pwForm.confirm ? "✅ Passwords match" : "❌ Passwords do not match"}
                    </p>
                  )}
                </div>
              ))}
              <div style={{ display: "flex", gap: 10, marginTop: 4 }}>
                <button type="button" onClick={closePasswordModal}
                  style={{ flex: 1, padding: "12px", borderRadius: 10, border: "2px solid #e0e7ff", background: "transparent", color: "#5a6a90", fontWeight: 700, fontSize: 14, cursor: "pointer", fontFamily: "inherit" }}>
                  Cancel
                </button>
                <button type="submit" disabled={pwLoading}
                  style={{ flex: 2, padding: "12px", borderRadius: 10, border: "none", background: "linear-gradient(135deg, #2563eb, #1e40af)", color: "#ffffff", fontWeight: 700, fontSize: 14, cursor: pwLoading ? "not-allowed" : "pointer", opacity: pwLoading ? 0.7 : 1, fontFamily: "inherit" }}>
                  {pwLoading ? "⏳ Saving..." : "🔑 Change Password"}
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
          {nav.map((item) => (
            <button
              key={item.path}
              className={"db-topnav__tab" + (isActive(item.path) ? " db-topnav__tab--active" : "")}
              onClick={() => navigate(item.path)}
              type="button"
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="db-topnav__right">
          
          <div style={{ position: "relative" }} onMouseEnter={handleProfileEnter} onMouseLeave={handleProfileLeave}>
            {showProfilePopup && (
              <div style={{ position: "absolute", top: "110%", right: 0, background: "#0f1117", border: "1px solid rgba(255,255,255,0.08)", borderRadius: 12, padding: "16px", zIndex: 9999, minWidth: 200, boxShadow: "0 8px 24px rgba(0,0,0,0.5)" }}>
                <p style={{ color: "#F0F4FF", fontWeight: 700, fontSize: 14, marginBottom: 2 }}>{user?.name || "Admin"}</p>
                <p style={{ color: "#606878", fontSize: 12, marginBottom: 12 }}>{user?.email || ""}</p>
                <button onClick={() => { setShowProfilePopup(false); setShowChangePassword(true); }}
                  style={{ width: "100%", padding: "9px", borderRadius: 8, border: "1.5px solid rgba(0,255,224,0.18)", background: "rgba(0,255,224,0.06)", color: "#00ffe0", cursor: "pointer", fontSize: 13, fontWeight: 700, fontFamily: "inherit" }}>
                  Change Password
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="admin-main">
        <Outlet context={{ user, onLogout, scanProps }} />
      </main>
    </div>
  );
}

export default React.memo(AdminLayout);
