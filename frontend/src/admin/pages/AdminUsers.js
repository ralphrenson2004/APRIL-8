import React, { useEffect, useState, useMemo, useRef, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import "../styles/AdminUsers.css";
import { getAdminUsers } from "../../api/api";
import NotificationBell from "../../components/NotificationBell";

const POLL_INTERVAL = 5000;

function riskClass(riskLevel) {
  const l = (riskLevel || "").toUpperCase();
  if (l === "CRITICAL") return "critical";
  if (l === "HIGH")     return "high";
  if (l === "MEDIUM")   return "medium";
  return "low";
}

function AdminUsers() {
  const navigate = useNavigate();
  const [users, setUsers]             = useState([]);
  const [loading, setLoading]         = useState(true);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [searchTerm, setSearchTerm]   = useState("");
  const [sortBy, setSortBy]           = useState("scans");
  const pollRef = useRef(null);

  const loadUsers = useCallback(async () => {
    try {
      const res  = await getAdminUsers();
      const list = res?.data?.data || res?.data || [];
      setUsers(list);
      setLastUpdated(new Date());
    } catch (e) {
      console.error("AdminUsers loadUsers error:", e);
      setUsers([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadUsers();
    pollRef.current = setInterval(loadUsers, POLL_INTERVAL);
    return () => clearInterval(pollRef.current);
  }, [loadUsers]);

  const filtered = useMemo(() => {
    const t = searchTerm.toLowerCase();
    let list = users.filter(
      (u) =>
        (u.name  || "").toLowerCase().includes(t) ||
        (u.email || "").toLowerCase().includes(t)
    );
    if (sortBy === "scans")    list = [...list].sort((a, b) => (b.total_scans    || 0) - (a.total_scans    || 0));
    if (sortBy === "critical") list = [...list].sort((a, b) => (b.critical_scans || 0) - (a.critical_scans || 0));
    if (sortBy === "vulns")    list = [...list].sort((a, b) => (b.total_vulns    || 0) - (a.total_vulns    || 0));
    if (sortBy === "name")     list = [...list].sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    return list;
  }, [users, searchTerm, sortBy]);

  const totalCompleted = users.reduce((s, u) => s + (u.completed_scans || 0), 0);
  const totalSubmitted = users.reduce((s, u) => s + (u.total_scans     || 0), 0);
  const totalCritical  = users.reduce((s, u) => s + (u.critical_scans  || 0), 0);
  const totalVulns     = users.reduce((s, u) => s + (u.total_vulns     || 0), 0);

  const getBorderColor = (user) => {
    if (user.critical_scans > 0) return "#ff453a";
    if (user.high_scans     > 0) return "#ff9f0a";
    if (user.medium_scans   > 0) return "#e5e5ea";
    if (user.total_scans    > 0) return "#30d158";
    return "var(--border)";
  };

  const getActivityLabel = (user) => {
    if (user.active_scans > 0)
      return { label: `⏳ ${user.active_scans} scanning`, color: "#ffd60a" };
    if (!user.latest_scan)
      return { label: "No scans yet", color: "var(--text-muted)" };
    return {
      label: `Last: ${new Date(user.latest_scan).toLocaleDateString("en-US", {
        month: "short", day: "numeric", year: "numeric",
      })}`,
      color: "var(--text-muted)",
    };
  };

  if (loading) return (
    <div className="users-page">
      <div className="page-loading"><div className="loading-spinner" /><span>Loading users...</span></div>
    </div>
  );

  return (
    <div className="users-page">

      <div className="page-header">
        <div className="page-header-left">
          <div className="page-eyebrow">USER MANAGEMENT</div>
          <h1 className="page-heading">All Accounts</h1>
          <p className="page-sub">
            Monitor analyst activity and scan behavior
            {lastUpdated && (
              <span style={{ marginLeft: 10, fontSize: 11, color: "#30d158", fontFamily: "monospace" }}>
                🟢 LIVE · {lastUpdated.toLocaleTimeString()}
              </span>
            )}
          </p>
        </div>

        <div className="page-header-stats" style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <div className="hstat">
            <span className="hstat-val">{users.length}</span>
            <span className="hstat-label">Users</span>
          </div>
          <div className="hstat">
            <span className="hstat-val cyan">{totalCompleted}</span>
            <span className="hstat-label">
              Completed
              {totalSubmitted > totalCompleted && (
                <span style={{ display: "block", fontSize: 10, color: "#8D99AE", fontWeight: 400 }}>
                  {totalSubmitted} submitted
                </span>
              )}
            </span>
          </div>
          <div className="hstat">
            <span className="hstat-val red">{totalCritical}</span>
            <span className="hstat-label">Critical</span>
          </div>
          <div className="hstat">
            <span className="hstat-val orange">{totalVulns}</span>
            <span className="hstat-label">Vulns</span>
          </div>
          <NotificationBell />
        </div>
      </div>

      <div className="page-filters">
        <div className="search-wrap">
          <span className="search-icon">⌕</span>
          <input
            type="text"
            placeholder="Search by name or email..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="search-input"
          />
          {searchTerm && (
            <button className="search-clear" onClick={() => setSearchTerm("")}>✕</button>
          )}
        </div>
        <div className="filter-group">
          <span className="filter-label">SORT BY</span>
          {["scans", "critical", "vulns", "name"].map((s) => (
            <button
              key={s}
              className={`filter-btn ${sortBy === s ? "active" : ""}`}
              onClick={() => setSortBy(s)}
            >
              {s.toUpperCase()}
            </button>
          ))}
        </div>
        <button className="filter-btn" onClick={loadUsers} style={{ marginLeft: "auto" }}>
          ↻ Refresh
        </button>
      </div>

      <div className="users-grid">
        {filtered.length === 0 ? (
          <div className="page-empty">
            <div className="page-empty-icon">◈</div>
            <div>{searchTerm ? "No users match your search" : "No users registered yet"}</div>
          </div>
        ) : (
          filtered.map((user, i) => {
            const activity    = getActivityLabel(user);
            const borderColor = getBorderColor(user);
            const hasGap      = (user.total_scans || 0) > (user.completed_scans || 0);

            return (
              <div
                key={user.id}
                className="user-card"
                onClick={() => navigate(`/admin/users/${user.id}`)}
                style={{ animationDelay: `${i * 50}ms`, borderTop: `2px solid ${borderColor}` }}
              >
                <div className="user-card-header">
                  <div className="user-avatar-wrap">
                    <div className="user-avatar">{user.name?.[0]?.toUpperCase() || "U"}</div>
                    {user.critical_scans > 0 && <div className="user-avatar-alert">!</div>}
                    {user.active_scans   > 0 && <div className="user-avatar-active" title="Scan in progress" />}
                  </div>
                  <div className="user-info">
                    <div className="user-name">{user.name || "Unknown"}</div>
                    <div className="user-email">{user.email}</div>
                  </div>
                  <span className={`role-badge role-badge--${user.role || "user"}`}>
                    {user.role || "user"}
                  </span>
                </div>

                <div className="user-card-stats">
                  <div className="ustat">
                    <span className="ustat-val">{user.completed_scans || 0}</span>
                    <span className="ustat-label">
                      Done
                      {hasGap && (
                        <span style={{ display: "block", fontSize: 9, color: "#8D99AE" }}>
                          /{user.total_scans} total
                        </span>
                      )}
                    </span>
                  </div>
                  <div className="ustat-divider" />
                  <div className="ustat">
                    <span className={`ustat-val ${riskClass(user.critical_scans > 0 ? "CRITICAL" : user.high_scans > 0 ? "HIGH" : "")}`}>
                      {user.critical_scans || 0}
                    </span>
                    <span className="ustat-label">Critical</span>
                  </div>
                  <div className="ustat-divider" />
                  <div className="ustat">
                    <span className={`ustat-val ${user.total_vulns > 0 ? "high" : ""}`}>
                      {user.total_vulns || 0}
                    </span>
                    <span className="ustat-label">Vulns</span>
                  </div>
                  {user.active_scans > 0 && (
                    <>
                      <div className="ustat-divider" />
                      <div className="ustat">
                        <span className="ustat-val" style={{ color: "#ffd60a" }}>{user.active_scans}</span>
                        <span className="ustat-label">Active</span>
                      </div>
                    </>
                  )}
                </div>

                {user.completed_scans > 0 && (
                  <div className="risk-bar">
                    {user.critical_scans > 0 && <div className="risk-bar-seg critical" style={{ flex: user.critical_scans }} title={`${user.critical_scans} Critical`} />}
                    {user.high_scans     > 0 && <div className="risk-bar-seg high"     style={{ flex: user.high_scans }}     title={`${user.high_scans} High`} />}
                    {user.medium_scans   > 0 && <div className="risk-bar-seg medium"   style={{ flex: user.medium_scans }}   title={`${user.medium_scans} Medium`} />}
                    {user.low_scans      > 0 && <div className="risk-bar-seg low"      style={{ flex: user.low_scans }}      title={`${user.low_scans} Low`} />}
                  </div>
                )}

                <div className="user-card-footer">
                  <span className="user-last-scan" style={{ color: activity.color }}>{activity.label}</span>
                  <span className="user-card-arrow">View →</span>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

export default React.memo(AdminUsers);