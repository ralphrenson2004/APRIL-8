import React, { useState, useEffect, useRef } from "react";
import { useLocation } from "react-router-dom";
import "../styles/AdminHistory.css";
import api, { deleteAdminScan, getScanDetail } from "../../api/api";

const PROCESSING_STATUSES = new Set(["pending", "queued", "processing", "uploaded", "running", "scanning"]);
const POLL_INTERVAL = 1500;

const SEV_COLOR = { CRITICAL: "#E63946", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#10b981" };
const SEV_ICON  = { CRITICAL: "☠", HIGH: "⚠", MEDIUM: "◆", LOW: "●" };

// Fix: corrected risk thresholds to match backend ProcessScan.php riskLevel()
// Higher score = safer app. Score 85 = LOW risk, score 10 = CRITICAL risk.
const normalizeRisk = (scan) => {
  if (scan.risk_level) {
    const lvl = scan.risk_level.toLowerCase().trim();
    if (lvl.includes("critical")) return "critical";
    if (lvl.includes("high"))     return "high";
    if (lvl.includes("medium") || lvl.includes("med")) return "medium";
    if (lvl.includes("low"))      return "low";
  }
  // Fallback: use score with correct thresholds (matches PHP riskLevel())
  const score = scan.risk_score ?? 0;
  if (score < 25) return "critical";
  if (score < 50) return "high";
  if (score < 75) return "medium";
  return "low";
};

const riskLabel    = (scan) => scan.risk_level ? scan.risk_level.toUpperCase() : normalizeRisk(scan).toUpperCase();
const getRiskScore = (scan) => (scan.risk_score !== null && scan.risk_score !== undefined) ? scan.risk_score : "—";

// ── PDF Export ────────────────────────────────────────────────────────
const exportPDF = (scan, vulns) => {
  const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  vulns.forEach(v => { const s = v.severity?.toUpperCase(); if (sevCounts[s] !== undefined) sevCounts[s]++; });
  const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"/><title>Security Report</title>
<style>*{margin:0;padding:0;box-sizing:border-box;}body{font-family:sans-serif;font-size:12px;color:#111;}.page{padding:32px 40px;}.header{background:#0D0D0D;color:#F1FAEE;padding:28px 32px;border-radius:8px;margin-bottom:24px;}.header h1{font-size:22px;font-weight:700;color:#E63946;}.sev-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px;}.sev-card{border-radius:8px;padding:14px;text-align:center;}.sev-card.critical{background:#fff0f2;border:1px solid #ffb3bf;}.sev-card.high{background:#fff8e6;border:1px solid #ffd680;}.sev-card.medium{background:#fffce6;border:1px solid #ffe680;}.sev-card.low{background:#edfff5;border:1px solid #80ffb3;}.count{font-size:30px;font-weight:700;}.critical .count{color:#e02040;}.high .count{color:#c06000;}.medium .count{color:#907000;}.low .count{color:#006830;}.lbl{font-size:10px;text-transform:uppercase;margin-top:4px;}.section-title{font-size:13px;font-weight:700;text-transform:uppercase;border-bottom:2px solid #E63946;padding-bottom:6px;margin-bottom:14px;}.vuln-item{border:1px solid #e0e8ff;border-radius:6px;padding:12px 14px;margin-bottom:10px;}.sev-badge{font-size:9px;padding:2px 8px;border-radius:3px;font-weight:700;}.sev-badge.CRITICAL{background:#ffe0e6;color:#c0002a;}.sev-badge.HIGH{background:#fff0d0;color:#a05000;}.sev-badge.MEDIUM{background:#fffccc;color:#806000;}.sev-badge.LOW{background:#e0fff0;color:#006030;}</style>
</head><body><div class="page">
<div class="header"><h1>⬡ VULNSCANNER — ADMIN SECURITY REPORT</h1><div style="font-size:10px;color:#8D99AE;margin-top:6px;">App: ${scan.app_name} · Scan ID: ${scan.id} · Date: ${new Date().toLocaleDateString()}</div></div>
<div class="sev-grid"><div class="sev-card critical"><div class="count">${sevCounts.CRITICAL}</div><div class="lbl">CRITICAL</div></div><div class="sev-card high"><div class="count">${sevCounts.HIGH}</div><div class="lbl">HIGH</div></div><div class="sev-card medium"><div class="count">${sevCounts.MEDIUM}</div><div class="lbl">MEDIUM</div></div><div class="sev-card low"><div class="count">${sevCounts.LOW}</div><div class="lbl">LOW</div></div></div>
<div class="section-title">Vulnerability Findings</div>
${vulns.map(v => `<div class="vuln-item"><span class="sev-badge ${v.severity?.toUpperCase()}">${v.severity?.toUpperCase()}</span> <strong>${v.title || v.name || "Unnamed"}</strong><div style="font-size:11px;color:#444;margin-top:6px;">${v.description || ""}</div>${v.recommendation ? `<div style="font-size:11px;color:#006830;margin-top:4px;">✔ ${v.recommendation}</div>` : ""}</div>`).join("")}
</div></body></html>`;
  const win = window.open("", "_blank");
  win.document.write(html);
  win.document.close();
  setTimeout(() => win.print(), 500);
};

// ── Inline Scan Result View ───────────────────────────────────────────
function AdminScanResultView({ scanId, onBack }) {
  const [scan,         setScan]         = useState(null);
  const [loading,      setLoading]      = useState(true);
  const [notFound,     setNotFound]     = useState(false);
  const [activeTab,    setActiveTab]    = useState("vulnerabilities");
  const [expandedVuln, setExpandedVuln] = useState(null);

  useEffect(() => {
    let pollInterval = null;
    let cancelled    = false;

    const fetchScan = async () => {
      try {
        const res    = await getScanDetail(scanId);
        if (cancelled) return;
        const record = res.data?.record;
        const data   = res.data?.data || res.data;
        if (!data) { setNotFound(true); setLoading(false); return; }

        let results = data.results || {};
        if (typeof results === "string") { try { results = JSON.parse(results); } catch { results = {}; } }

        const rawName   = record?.app_name || record?.filename || "Unknown App";
        const cleanName = rawName.replace(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_/i, "");
        const status    = record?.status ?? "processing";

        setScan({
          ...data,
          id:              record?.id         ?? data?.id,
          filename:        record?.filename   ?? data?.filename,
          file_size:       record?.file_size  ?? data?.file_size,
          status,
          created_at:      record?.created_at ?? data?.created_at,
          risk_score:      record?.risk_score ?? results?.risk_score  ?? 0,
          risk_level:      record?.risk_level ?? results?.risk_level  ?? "LOW",
          vulnerabilities: results?.vulnerabilities || data?.vulnerabilities || [],
          permissions:     results?.permissions     || data?.permissions     || [],
          summary:         results?.summary         || data?.summary         || {},
          severity_counts: results?.severity_counts || data?.severity_counts || {},
          user:            record?.user ?? data?.user,
          app_name:        cleanName,
        });
        setLoading(false);
        if (status === "COMPLETED" || status === "FAILED") clearInterval(pollInterval);
      } catch {
        if (cancelled) return;
        setNotFound(true);
        setLoading(false);
        clearInterval(pollInterval);
      }
    };

    fetchScan();
    pollInterval = setInterval(fetchScan, 3000);
    return () => { cancelled = true; clearInterval(pollInterval); };
  }, [scanId]);

  const backBtn = (
    <button onClick={onBack} style={{
      background: "rgba(14,165,233,0.1)", border: "1px solid rgba(14,165,233,0.25)",
      color: "#0ea5e9", padding: "8px 16px", borderRadius: 8, fontSize: 13,
      fontWeight: 600, cursor: "pointer", marginBottom: 20, display: "inline-block",
    }}>← Back to History</button>
  );

  if (loading && !scan) return <div style={{ padding: 32 }}>{backBtn}<div style={{ color: "#7a90aa", marginTop: 16 }}>Loading scan results...</div></div>;
  if (notFound)         return <div style={{ padding: 32 }}>{backBtn}<div style={{ color: "#7a90aa", marginTop: 16 }}>Scan not found.</div></div>;
  if (!scan)            return null;

  const vulns    = scan.vulnerabilities || [];
  const perms    = scan.permissions     || [];
  const severity = scan.summary?.severity_counts || scan.severity_counts || {};

  return (
    <div style={{ padding: "24px 32px", animation: "slideIn 0.25s ease" }}>
      <style>{`@keyframes slideIn{from{opacity:0;transform:translateX(12px)}to{opacity:1;transform:translateX(0)}}`}</style>

      <div style={{ display: "flex", alignItems: "flex-start", gap: 16, marginBottom: 24, flexWrap: "wrap" }}>
        <button onClick={onBack} style={{
          background: "rgba(14,165,233,0.1)", border: "1px solid rgba(14,165,233,0.25)",
          color: "#0ea5e9", padding: "8px 16px", borderRadius: 8, fontSize: 13,
          fontWeight: 600, cursor: "pointer", flexShrink: 0,
        }}>← Back to History</button>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h1 style={{ color: "#e2eaf6", fontSize: 20, fontWeight: 700, margin: 0, wordBreak: "break-all" }}>{scan.app_name}</h1>
          <div style={{ fontSize: 12, color: "#7a90aa", marginTop: 4, fontFamily: "monospace" }}>
            ID: {scan.id} · {scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}
            {scan.user && <span style={{ color: "#0ea5e9", marginLeft: 8 }}>· {scan.user.name} ({scan.user.email})</span>}
          </div>
        </div>
        <button onClick={() => exportPDF(scan, vulns)} style={{
          background: "linear-gradient(135deg, #ef4444, #b91c1c)", border: "none",
          color: "#fff", padding: "9px 18px", borderRadius: 7, fontSize: 13,
          fontWeight: 600, cursor: "pointer", flexShrink: 0,
        }}>📄 Export PDF</button>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12, marginBottom: 24 }}>
        {["CRITICAL","HIGH","MEDIUM","LOW"].map(sev => (
          <div key={sev} style={{ background: "#111827", border: `1px solid ${SEV_COLOR[sev]}33`, borderRadius: 12, padding: 16, textAlign: "center" }}>
            <div style={{ fontSize: 28, fontWeight: 800, color: SEV_COLOR[sev] }}>{severity[sev] ?? 0}</div>
            <div style={{ fontSize: 11, color: "#7a90aa", marginTop: 4 }}>{sev}</div>
            <div style={{ fontSize: 16, marginTop: 2 }}>{SEV_ICON[sev]}</div>
          </div>
        ))}
        <div style={{ background: "#111827", border: "1px solid rgba(139,92,246,0.3)", borderRadius: 12, padding: 16, textAlign: "center" }}>
          <div style={{ fontSize: 28, fontWeight: 800, color: "#8b5cf6" }}>{perms.length}</div>
          <div style={{ fontSize: 11, color: "#7a90aa", marginTop: 4 }}>PERMISSIONS</div>
          <div style={{ fontSize: 16, marginTop: 2 }}>🔑</div>
        </div>
      </div>

      <div style={{ display: "flex", gap: 4, marginBottom: 16, background: "rgba(255,255,255,0.03)", borderRadius: 10, padding: 4 }}>
        {[["vulnerabilities", `🐛 Vulnerabilities (${vulns.length})`], ["permissions", `🔑 Permissions (${perms.length})`], ["summary", "📋 Summary"]].map(([key, label]) => (
          <button key={key} onClick={() => setActiveTab(key)} style={{
            flex: 1, padding: "10px", border: "none", borderRadius: 8, cursor: "pointer",
            fontSize: 13, fontWeight: 600,
            background: activeTab === key ? "rgba(14,165,233,0.15)" : "transparent",
            color:      activeTab === key ? "#0ea5e9" : "#7a90aa",
          }}>{label}</button>
        ))}
      </div>

      {activeTab === "vulnerabilities" && (
        <div>
          {vulns.length === 0 && <div style={{ textAlign: "center", color: "#7a90aa", padding: 32 }}>✅ No vulnerabilities found</div>}
          {vulns.map((v, i) => (
            <div key={i} onClick={() => setExpandedVuln(expandedVuln === i ? null : i)} style={{
              background: "#111827", border: "1px solid #1e2d42", borderRadius: 10,
              padding: "14px 16px", marginBottom: 8, cursor: "pointer",
              transition: "border-color 0.2s",
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span style={{
                  fontSize: 11, padding: "3px 8px", borderRadius: 4, fontWeight: 700,
                  background: (SEV_COLOR[v.severity] || "#888") + "22",
                  color:      SEV_COLOR[v.severity] || "#888",
                  border:     `1px solid ${(SEV_COLOR[v.severity] || "#888")}44`,
                  flexShrink: 0,
                }}>{SEV_ICON[v.severity]} {v.severity}</span>
                <span style={{ flex: 1, color: "#e2eaf6", fontSize: 14, fontWeight: 600 }}>{v.title || v.name}</span>
                <span style={{ color: "#3d5068", fontSize: 12 }}>{expandedVuln === i ? "▲" : "▼"}</span>
              </div>
              {expandedVuln === i && (
                <div style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid #1e2d42", color: "#7a90aa", fontSize: 13, lineHeight: 1.7, display: "flex", flexDirection: "column", gap: 6 }}>
                  {v.description    && <p><strong style={{ color: "#e2eaf6" }}>Description:</strong> {v.description}</p>}
                  {v.file           && <p><strong style={{ color: "#e2eaf6" }}>File:</strong> <code style={{ background: "#0d1420", padding: "1px 6px", borderRadius: 4, fontSize: 12 }}>{v.file}</code></p>}
                  {v.location       && <p><strong style={{ color: "#e2eaf6" }}>Location:</strong> <code style={{ background: "#0d1420", padding: "1px 6px", borderRadius: 4, fontSize: 12 }}>{v.location}</code></p>}
                  {v.count          && <p><strong style={{ color: "#e2eaf6" }}>Occurrences:</strong> {v.count}</p>}
                  {v.recommendation && <p><strong style={{ color: "#22c55e" }}>Recommendation:</strong> {v.recommendation}</p>}
                  {v.cvss_score     && <p><strong style={{ color: "#e2eaf6" }}>CVSS Score:</strong> {v.cvss_score}</p>}
                  {v.cve            && <p><strong style={{ color: "#e2eaf6" }}>CVE:</strong> {v.cve}</p>}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {activeTab === "permissions" && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: 10 }}>
          {perms.length === 0 && <div style={{ color: "#7a90aa", padding: 16 }}>No permissions data found</div>}
          {perms.map((p, i) => (
            <div key={i} style={{
              background: "#111827",
              border: `1px solid ${p.dangerous ? "rgba(239,68,68,0.3)" : "#1e2d42"}`,
              borderRadius: 8, padding: "12px 14px", display: "flex", gap: 10,
            }}>
              <span style={{ color: p.dangerous ? "#ef4444" : "#22c55e", fontSize: 16 }}>{p.dangerous ? "⚠" : "✓"}</span>
              <div>
                <div style={{ fontSize: 13, color: "#e2eaf6", fontWeight: 600 }}>{p.name || p}</div>
                {p.description && <div style={{ fontSize: 11, color: "#7a90aa", marginTop: 3 }}>{p.description}</div>}
              </div>
            </div>
          ))}
        </div>
      )}

      {activeTab === "summary" && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))", gap: 16 }}>
          {[
            { title: "App Information", rows: [
              ["App Name",   scan.app_name || "—"],
              ["Scan ID",    scan.id],
              ["Status",     (scan.status || "COMPLETED").toUpperCase()],
              ["Scanned At", scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"],
              ["File Size",  scan.file_size ? (scan.file_size / 1024 / 1024).toFixed(2) + " MB" : "—"],
            ]},
            { title: "Risk Assessment", rows: [
              ["Risk Score",  scan.risk_score ?? "—"],
              ["Risk Level",  scan.risk_level || "—"],
              ["Total Issues",vulns.length],
              ["Permissions", perms.length],
              ["Analyst",     scan.user?.name || "—"],
            ]},
            { title: "Severity Breakdown", rows: ["CRITICAL","HIGH","MEDIUM","LOW"].map(s => [s, severity[s] ?? 0]) },
          ].map(({ title, rows }) => (
            <div key={title} style={{ background: "#111827", border: "1px solid #1e2d42", borderRadius: 10, padding: "18px 20px" }}>
              <h3 style={{ fontSize: 12, color: "#7a90aa", textTransform: "uppercase", marginBottom: 14, letterSpacing: "0.08em" }}>{title}</h3>
              {rows.map(([label, value]) => (
                <div key={label} style={{ display: "flex", justifyContent: "space-between", marginBottom: 10, fontSize: 13 }}>
                  <span style={{ color: "#7a90aa" }}>{label}</span>
                  <span style={{ color: SEV_COLOR[label] || "#e2eaf6", fontWeight: 600 }}>{value}</span>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════
// ── Main AdminHistory ─────────────────────────────────────────────────
// ══════════════════════════════════════════════════════════════════════
export default function AdminHistory() {
  const location = useLocation();

  const [scans,        setScans]        = useState([]);
  const [loading,      setLoading]      = useState(true);
  const [lastUpdated,  setLastUpdated]  = useState(null);
  const [searchTerm,   setSearchTerm]   = useState("");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterRisk,   setFilterRisk]   = useState("all");
  const [deleteModal,  setDeleteModal]  = useState({ open: false, scanId: null, scanName: "" });
  const [viewingScan,  setViewingScan]  = useState(null);
  const pollRef = useRef(null);

  // Bug #11 Fix: ref guard so auto-open only fires once, even across re-renders
  const autoOpenedRef = useRef(false);

  useEffect(() => {
    const openId = location.state?.openScanId;
    if (openId && !autoOpenedRef.current) {
      autoOpenedRef.current = true;
      setViewingScan({ id: openId });
      window.history.replaceState({}, document.title);
    }
  }, [location.state]);

  useEffect(() => {
    loadScans();
    pollRef.current = setInterval(loadScans, POLL_INTERVAL);
    return () => clearInterval(pollRef.current);
  }, []);

  // Fix: pause polling while detail view is open to avoid wasted API calls
  useEffect(() => {
    if (viewingScan) {
      clearInterval(pollRef.current);
    } else {
      clearInterval(pollRef.current);
      loadScans();
      pollRef.current = setInterval(loadScans, POLL_INTERVAL);
    }
    return () => clearInterval(pollRef.current);
  }, [viewingScan]);

  const loadScans = async () => {
    try {
      const res      = await api.get("/admin/scans");
      const scanData = res?.data?.data || res?.data || [];
      setScans(scanData);
      setLastUpdated(new Date());
    } catch (e) { console.error(e); setScans([]); }
    finally { setLoading(false); }
  };

  const confirmDelete = (scanId, scanName) => setDeleteModal({ open: true, scanId, scanName });
  const closeModal    = () => setDeleteModal({ open: false, scanId: null, scanName: "" });

  const handleDelete = async () => {
    try {
      await deleteAdminScan(deleteModal.scanId);
      closeModal();
      loadScans();
    } catch (e) {
      console.error(e);
      alert(e?.response?.data?.message || "Failed to delete scan");
    }
  };

  const processingScans = scans.filter(s => PROCESSING_STATUSES.has((s.status || "").toLowerCase()));
  const completedScans  = scans.filter(s => !PROCESSING_STATUSES.has((s.status || "").toLowerCase()));

  const filtered = completedScans.filter((s) => {
    const q = searchTerm.toLowerCase();
    const matchSearch = !q || s.app_name?.toLowerCase().includes(q) || s.filename?.toLowerCase().includes(q)
      || s.user?.name?.toLowerCase().includes(q) || s.user?.email?.toLowerCase().includes(q);
    const matchStatus = filterStatus === "all" || s.status === filterStatus;
    const matchRisk   = filterRisk   === "all" || normalizeRisk(s) === filterRisk;
    return matchSearch && matchStatus && matchRisk;
  });

  const stats = {
    total:     scans.length,
    critical:  scans.filter(s => normalizeRisk(s) === "critical").length,
    completed: completedScans.length,
    active:    processingScans.length,
  };

  if (viewingScan) {
    return (
      <div className="history-page">
        {deleteModal.open && (
          <div className="modal-overlay" onClick={closeModal}>
            <div className="modal-box" onClick={e => e.stopPropagation()}>
              <div className="modal-icon">🗑</div>
              <h2 className="modal-title">Delete Scan?</h2>
              <p className="modal-message">This action <strong>cannot be undone</strong>.</p>
              <div className="modal-actions">
                <button className="btn-modal-cancel" onClick={closeModal}>Cancel</button>
                <button className="btn-modal-delete" onClick={handleDelete}>Yes, Delete</button>
              </div>
            </div>
          </div>
        )}
        <AdminScanResultView scanId={viewingScan.id} onBack={() => setViewingScan(null)} />
      </div>
    );
  }

  if (loading) return (
    <div className="history-page">
      <div className="page-loading"><div className="loading-spinner" /><span>Loading scan history...</span></div>
    </div>
  );

  return (
    <div className="history-page">
      {deleteModal.open && (
        <div className="modal-overlay" onClick={closeModal}>
          <div className="modal-box" onClick={e => e.stopPropagation()}>
            <div className="modal-icon">🗑</div>
            <h2 className="modal-title">Delete Scan?</h2>
            <p className="modal-message">
              You are about to delete scan <strong>#{deleteModal.scanId}</strong>
              {deleteModal.scanName ? ` — ${deleteModal.scanName}` : ""}.<br />
              This action <strong>cannot be undone</strong>.
            </p>
            <div className="modal-actions">
              <button className="btn-modal-cancel" onClick={closeModal}>Cancel</button>
              <button className="btn-modal-delete" onClick={handleDelete}>Yes, Delete</button>
            </div>
          </div>
        </div>
      )}

      <div className="page-header">
        <div className="page-header-left">
          <div className="page-eyebrow">SCAN HISTORY</div>
          <h1 className="page-heading">All Scans</h1>
          <p className="page-sub">
            Complete audit trail of all security analyses
            {lastUpdated && (
              <span style={{ marginLeft: 10, fontSize: 11, color: "#30d158", fontFamily: "monospace" }}>
                🟢 LIVE · {lastUpdated.toLocaleTimeString()}
              </span>
            )}
          </p>
        </div>
        <div className="page-header-stats">
          <div className="hstat"><span className="hstat-val">{stats.total}</span><span className="hstat-label">Total</span></div>
          <div className="hstat"><span className="hstat-val" style={{ color: "#ffd60a" }}>{stats.active}</span><span className="hstat-label">Active</span></div>
          <div className="hstat"><span className="hstat-val red">{stats.critical}</span><span className="hstat-label">Critical</span></div>
          <div className="hstat"><span className="hstat-val green">{stats.completed}</span><span className="hstat-label">Completed</span></div>
        </div>
      </div>

      {processingScans.length > 0 && (
        <div className="table-card" style={{ borderLeft: "3px solid #ffd60a", marginBottom: 16 }}>
          <div className="table-card-head">
            <h2 style={{ color: "#ffd60a" }}>⏳ Scans In Progress ({processingScans.length})</h2>
            <span style={{ fontSize: 11, color: "#ffd60a", fontFamily: "monospace" }}>Auto-refreshing every 1.5s...</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>ID</th><th>User</th><th>Application</th><th>Status</th><th>Date</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {processingScans.map(scan => (
                  <tr key={scan.id}>
                    <td><span className="scan-id">#{scan.id}</span></td>
                    <td>
                      <div className="user-mini">
                        <div className="user-mini-avatar">{scan.user?.name?.[0]?.toUpperCase() || "U"}</div>
                        <div>
                          <div className="user-mini-name">{scan.user?.name || "Unknown"}</div>
                          <div className="user-mini-email">{scan.user?.email || ""}</div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <div className="app-cell">
                        <span className="app-icon">{scan.app_name?.endsWith(".ipa") ? "🍎" : "🤖"}</span>
                        <span className="app-name">{scan.app_name || scan.filename}</span>
                      </div>
                    </td>
                    <td><span className="status-badge status-badge--scanning">⏳ {scan.status}</span></td>
                    <td><span className="date-cell">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}</span></td>
                    <td>
                      <div className="action-buttons">
                        <button className="btn-delete" onClick={() => confirmDelete(scan.id, scan.app_name || scan.filename)} title="Delete">🗑</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="page-filters">
        <div className="search-wrap">
          <span className="search-icon">⌕</span>
          <input type="text" placeholder="Search by app, user or email..." value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)} className="search-input" />
          {searchTerm && <button className="search-clear" onClick={() => setSearchTerm("")}>✕</button>}
        </div>
        <div className="filter-group">
          <span className="filter-label">STATUS</span>
          {["all","completed","failed"].map(s => (
            <button key={s} className={`filter-btn ${filterStatus === s ? "active" : ""}`} onClick={() => setFilterStatus(s)}>{s.toUpperCase()}</button>
          ))}
        </div>
        <div className="filter-group">
          <span className="filter-label">RISK</span>
          {["all","critical","high","medium","low"].map(r => (
            <button key={r} className={`filter-btn filter-btn--${r} ${filterRisk === r ? "active" : ""}`} onClick={() => setFilterRisk(r)}>{r.toUpperCase()}</button>
          ))}
        </div>
      </div>

      <div className="table-card">
        <div className="table-card-head">
          <h2>Completed Scans</h2>
          <span className="section-count-tag">{filtered.length} / {completedScans.length} ENTRIES</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>ID</th><th>User</th><th>Application</th><th>Risk</th><th>Vulns</th><th>Status</th><th>Date</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr><td colSpan={8}><div className="table-empty"><div style={{ fontSize: 32, marginBottom: 8 }}>◎</div>{searchTerm || filterStatus !== "all" || filterRisk !== "all" ? "No scans match your filters" : "No completed scans yet"}</div></td></tr>
              ) : (
                filtered.map((scan) => {
                  const risk  = normalizeRisk(scan);
                  const score = getRiskScore(scan);
                  return (
                    <tr key={scan.id}>
                      <td><span className="scan-id">#{scan.id}</span></td>
                      <td>
                        <div className="user-mini">
                          <div className="user-mini-avatar">{scan.user?.name?.[0]?.toUpperCase() || "U"}</div>
                          <div>
                            <div className="user-mini-name">{scan.user?.name || "Unknown"}</div>
                            <div className="user-mini-email">{scan.user?.email || ""}</div>
                          </div>
                        </div>
                      </td>
                      <td>
                        <div className="app-cell">
                          <span className="app-icon">{scan.app_name?.endsWith(".ipa") ? "🍎" : "🤖"}</span>
                          <span className="app-name">{scan.app_name || scan.filename}</span>
                        </div>
                      </td>
                      <td><span className={`risk-badge risk-badge--${risk}`}>{riskLabel(scan)} · {score}</span></td>
                      <td><span className="vuln-count">{scan.vulnerabilities_count || 0}</span></td>
                      <td><span className={`status-badge status-badge--${scan.status || "pending"}`}>{scan.status || "pending"}</span></td>
                      <td><span className="date-cell">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}</span></td>
                      <td>
                        <div className="action-buttons">
                          <button className="btn-view" onClick={() => setViewingScan({ id: scan.id })} title="View Scan Result">👁</button>
                          <button className="btn-delete" onClick={() => confirmDelete(scan.id, scan.app_name || scan.filename)} title="Delete Scan">🗑</button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}