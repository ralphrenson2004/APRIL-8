import React, { useState, useEffect, useMemo, useRef, useCallback } from "react";
import "../styles/AdminResults.css";
import api, { getScanDetail, deleteAdminScan } from "../../api/api";
import { pushNotif, N_TYPE } from "../../components/NotificationBell";

const PROCESSING_STATUSES = new Set(["pending", "queued", "processing", "uploaded", "running", "scanning"]);
const POLL_INTERVAL = 1500;

const SEV_COLOR = { CRITICAL: "#E63946", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#10b981" };
const SEV_ICON  = { CRITICAL: "☠", HIGH: "⚠", MEDIUM: "◆", LOW: "●" };

// ── Helper: get current user name from localStorage ───────────────────────────
function getCurrentUserName() {
  try {
    const u = JSON.parse(localStorage.getItem("auth_user") || "null");
    return u?.name || u?.email || "Admin";
  } catch { return "Admin"; }
}


function DeleteModal({ scan, onConfirm, onCancel }) {
  return (
    <div className="modal-overlay" onClick={onCancel}>
      <div className="modal-box" onClick={(e) => e.stopPropagation()}>
        <div className="modal-icon">🗑️</div>
        <h2 className="modal-title">Delete Scan?</h2>
        <p className="modal-desc">You're about to permanently delete:</p>
        <div className="modal-target">
          <strong>{scan.app_name || scan.filename || "Unknown App"}</strong>
          <span>ID: #{scan.id} · {scan.user?.name || scan.user?.email || "Unknown User"}</span>
        </div>
        <p className="modal-warn">⚠️ This will remove the scan and all its results. This cannot be undone.</p>
        <div className="modal-actions">
          <button className="modal-btn modal-btn--cancel" onClick={onCancel}>Cancel</button>
          <button className="modal-btn modal-btn--confirm" onClick={onConfirm}>Yes, Delete</button>
        </div>
      </div>
    </div>
  );
}

// ── Inline Scan Result View ───────────────────────────────────────────────────
function AdminScanResultView({ scanId, onBack }) {
  const [scan,         setScan]         = useState(null);
  const [loading,      setLoading]      = useState(true);
  const [notFound,     setNotFound]     = useState(false);
  const [activeTab,    setActiveTab]    = useState("vulnerabilities");
  const [expandedVuln, setExpandedVuln] = useState(null);

  useEffect(() => {
    let pollInterval = null;
    let cancelled = false;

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

  if (loading && !scan) return (
    <div style={{ padding: 32 }}>
      <button onClick={onBack} style={{ background: "rgba(14,165,233,0.1)", border: "1px solid rgba(14,165,233,0.25)", color: "#0ea5e9", padding: "8px 16px", borderRadius: 8, fontSize: 13, fontWeight: 600, cursor: "pointer", marginBottom: 20, display: "inline-block" }}>← Back to Results</button>
      <div style={{ color: "#7a90aa", marginTop: 16 }}>Loading scan results...</div>
    </div>
  );
  if (notFound) return (
    <div style={{ padding: 32 }}>
      <button onClick={onBack} style={{ background: "rgba(14,165,233,0.1)", border: "1px solid rgba(14,165,233,0.25)", color: "#0ea5e9", padding: "8px 16px", borderRadius: 8, fontSize: 13, fontWeight: 600, cursor: "pointer", marginBottom: 20, display: "inline-block" }}>← Back to Results</button>
      <div style={{ color: "#7a90aa", marginTop: 16 }}>Scan not found.</div>
    </div>
  );
  if (!scan) return null;

  const vulns    = scan.vulnerabilities || [];
  const perms    = scan.permissions     || [];
  const severity = scan.summary?.severity_counts || scan.severity_counts || {};

  const exportPDF = () => {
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

  return (
    <div style={{ padding: "24px 32px", animation: "slideIn 0.25s ease" }}>
      <style>{`@keyframes slideIn{from{opacity:0;transform:translateX(12px)}to{opacity:1;transform:translateX(0)}}`}</style>

      <div style={{ display: "flex", alignItems: "flex-start", gap: 16, marginBottom: 24, flexWrap: "wrap" }}>
        <button onClick={onBack} style={{ background: "rgba(14,165,233,0.1)", border: "1px solid rgba(14,165,233,0.25)", color: "#0ea5e9", padding: "8px 16px", borderRadius: 8, fontSize: 13, fontWeight: 600, cursor: "pointer", flexShrink: 0 }}>← Back to Results</button>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h1 style={{ color: "#e2eaf6", fontSize: 20, fontWeight: 700, margin: 0, wordBreak: "break-all" }}>{scan.app_name}</h1>
          <div style={{ fontSize: 12, color: "#7a90aa", marginTop: 4, fontFamily: "monospace" }}>
            ID: {scan.id} · {scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}
            {scan.user && <span style={{ color: "#0ea5e9", marginLeft: 8 }}>· {scan.user.name} ({scan.user.email})</span>}
          </div>
        </div>
        <button onClick={exportPDF} style={{ background: "linear-gradient(135deg, #ef4444, #b91c1c)", border: "none", color: "#fff", padding: "9px 18px", borderRadius: 7, fontSize: 13, fontWeight: 600, cursor: "pointer", flexShrink: 0 }}>📄 Export PDF</button>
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
          <button key={key} onClick={() => setActiveTab(key)} style={{ flex: 1, padding: "10px", border: "none", borderRadius: 8, cursor: "pointer", fontSize: 13, fontWeight: 600, background: activeTab === key ? "rgba(14,165,233,0.15)" : "transparent", color: activeTab === key ? "#0ea5e9" : "#7a90aa" }}>{label}</button>
        ))}
      </div>

      {activeTab === "vulnerabilities" && (
        <div>
          {vulns.length === 0 && <div style={{ textAlign: "center", color: "#7a90aa", padding: 32 }}>✅ No vulnerabilities found</div>}
          {vulns.map((v, i) => (
            <div key={i} onClick={() => setExpandedVuln(expandedVuln === i ? null : i)} style={{ background: "#111827", border: "1px solid #1e2d42", borderRadius: 10, padding: "14px 16px", marginBottom: 8, cursor: "pointer" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span style={{ fontSize: 11, padding: "3px 8px", borderRadius: 4, fontWeight: 700, background: (SEV_COLOR[v.severity] || "#888") + "22", color: SEV_COLOR[v.severity] || "#888", border: `1px solid ${(SEV_COLOR[v.severity] || "#888")}44`, flexShrink: 0 }}>{SEV_ICON[v.severity]} {v.severity}</span>
                <span style={{ flex: 1, color: "#e2eaf6", fontSize: 14, fontWeight: 600 }}>{v.title || v.name}</span>
                <span style={{ color: "#3d5068", fontSize: 12 }}>{expandedVuln === i ? "▲" : "▼"}</span>
              </div>
              {expandedVuln === i && (
                <div style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid #1e2d42", color: "#7a90aa", fontSize: 13, lineHeight: 1.7, display: "flex", flexDirection: "column", gap: 6 }}>
                  {v.description    && <p><strong style={{ color: "#e2eaf6" }}>Description:</strong> {v.description}</p>}
                  {v.file           && <p><strong style={{ color: "#e2eaf6" }}>File:</strong> <code style={{ background: "#0d1420", padding: "1px 6px", borderRadius: 4, fontSize: 12 }}>{v.file}</code></p>}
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
            <div key={i} style={{ background: "#111827", border: `1px solid ${p.dangerous ? "rgba(239,68,68,0.3)" : "#1e2d42"}`, borderRadius: 8, padding: "12px 14px", display: "flex", gap: 10 }}>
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
            { title: "App Information",   rows: [["App Name", scan.app_name || "—"], ["Scan ID", scan.id], ["Status", (scan.status || "COMPLETED").toUpperCase()], ["Scanned At", scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"], ["File Size", scan.file_size ? (scan.file_size / 1024 / 1024).toFixed(2) + " MB" : "—"]] },
            { title: "Risk Assessment",   rows: [["Risk Score", scan.risk_score ?? "—"], ["Risk Level", scan.risk_level || "—"], ["Total Issues", vulns.length], ["Permissions", perms.length], ["Analyst", scan.user?.name || "—"]] },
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

// ── Main AdminResults ─────────────────────────────────────────────────────────
export default function AdminResults() {
  const [scans, setScans]               = useState([]);
  const [loading, setLoading]           = useState(true);
  const [lastUpdated, setLastUpdated]   = useState(null);
  const [searchTerm, setSearchTerm]     = useState("");
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleting, setDeleting]         = useState(false);
  const [viewingScan, setViewingScan]   = useState(null);
  const pollRef = useRef(null);

  const loadResults = useCallback(async () => {
    try {
      const res = await api.get("/admin/scans");
      setScans(res?.data?.data || res?.data || []);
      setLastUpdated(new Date());
    } catch (e) { console.error(e); setScans([]); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    loadResults();
    pollRef.current = setInterval(loadResults, POLL_INTERVAL);
    return () => clearInterval(pollRef.current);
  }, [loadResults]);

  // ── Delete with notification ──────────────────────────────────────────────
  const handleDeleteConfirm = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    const scan        = deleteTarget;
    const deletedBy   = getCurrentUserName();
    const scanOwner   = scan.user?.name || scan.user?.email || "Unknown User";

    try {
      await deleteAdminScan(scan.id);
      setScans((prev) => prev.filter((s) => s.id !== scan.id));
      setDeleteTarget(null);

      // Push notification — visible to everyone including user tab
      await pushNotif({
        type:      N_TYPE.DELETED,
        title:     scan.app_name || scan.filename || "Unknown",
        detail:    `Deleted by ${deletedBy} · Owner: ${scanOwner}`,
        riskLevel: scan.risk_level   || null,
        vulnCount: scan.vulnerabilities_count ?? scan.total_vulnerabilities ?? null,
        startTime: scan.created_at  || null,
        endTime:   scan.updated_at  || null,
      });
    } catch (e) {
      console.error("Delete failed:", e);
      alert("Failed to delete scan. Please try again.");
    } finally {
      setDeleting(false);
    }
  };

  const getRiskClass = (level) => {
    const l = String(level || "").toUpperCase();
    if (l === "CRITICAL") return "critical";
    if (l === "HIGH")     return "high";
    if (l === "MEDIUM")   return "medium";
    return "low";
  };

  const processingScans = useMemo(
    () => scans.filter(s => PROCESSING_STATUSES.has((s.status || "").toLowerCase())),
    [scans]
  );
  const completedScans = useMemo(
    () => scans.filter(s => !PROCESSING_STATUSES.has((s.status || "").toLowerCase())),
    [scans]
  );

  const summary = useMemo(() => {
    const totalVulns = completedScans.reduce((a, s) => a + (s.vulnerabilities_count ?? 0), 0);
    const critical   = completedScans.filter(s => (s.risk_level || "").toUpperCase() === "CRITICAL").length;
    const high       = completedScans.filter(s => (s.risk_level || "").toUpperCase() === "HIGH").length;
    return { total: completedScans.length, totalVulns, critical, high, active: processingScans.length };
  }, [completedScans, processingScans]);

  const filtered = useMemo(() => {
    const q = searchTerm.toLowerCase();
    return completedScans.filter(s =>
      !q ||
      s.app_name?.toLowerCase().includes(q) ||
      s.user?.name?.toLowerCase().includes(q) ||
      s.user?.email?.toLowerCase().includes(q)
    );
  }, [completedScans, searchTerm]);

  if (viewingScan) {
    return (
      <div className="results-page">
        {deleteTarget && <DeleteModal scan={deleteTarget} onConfirm={handleDeleteConfirm} onCancel={() => !deleting && setDeleteTarget(null)} />}
        <AdminScanResultView scanId={viewingScan.id} onBack={() => setViewingScan(null)} />
      </div>
    );
  }

  if (loading) return (
    <div className="results-page"><div className="page-loading"><div className="loading-spinner" /><span>Loading results...</span></div></div>
  );

  return (
    <div className="results-page">
      {deleteTarget && <DeleteModal scan={deleteTarget} onConfirm={handleDeleteConfirm} onCancel={() => !deleting && setDeleteTarget(null)} />}

      <div className="page-header">
        <div className="page-header-left">
          <div className="page-eyebrow">VULNERABILITY INTELLIGENCE</div>
          <h1 className="page-heading">Scan Results</h1>
          <p className="page-sub">
            Aggregated vulnerability data across all users and applications
            {lastUpdated && (
              <span style={{ marginLeft: 10, fontSize: 11, color: "#30d158", fontFamily: "monospace" }}>
                🟢 LIVE · {lastUpdated.toLocaleTimeString()}
              </span>
            )}
          </p>
        </div>
      </div>

      {processingScans.length > 0 && (
        <div style={{ background: "rgba(255,214,10,0.08)", border: "1px solid rgba(255,214,10,0.3)", borderRadius: 10, padding: "12px 18px", marginBottom: 16, display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ fontSize: 18 }}>⏳</span>
          <span style={{ color: "#ffd60a", fontFamily: "monospace", fontSize: 13 }}>
            {processingScans.length} scan{processingScans.length > 1 ? "s" : ""} currently processing — results will appear here when completed
          </span>
        </div>
      )}

      <div className="results-summary-grid">
        <div className="rscard blue"><div className="rscard-label">Completed Scans</div><div className="rscard-value">{summary.total}</div><div className="rscard-sub">All time</div></div>
        <div className="rscard" style={{ borderColor: "#ffd60a" }}><div className="rscard-label" style={{ color: "#ffd60a" }}>Processing</div><div className="rscard-value" style={{ color: "#ffd60a" }}>{summary.active}</div><div className="rscard-sub">In progress</div></div>
        <div className="rscard red"><div className="rscard-label">Critical Risk</div><div className="rscard-value">{summary.critical}</div><div className="rscard-sub">Immediate action required</div></div>
        <div className="rscard orange"><div className="rscard-label">High Risk</div><div className="rscard-value">{summary.high}</div><div className="rscard-sub">Needs attention</div></div>
        <div className="rscard purple"><div className="rscard-label">Total Vulnerabilities</div><div className="rscard-value">{summary.totalVulns}</div><div className="rscard-sub">Across all applications</div></div>
      </div>

      <div className="table-card">
        <div className="table-card-head">
          <h2>Completed Results</h2>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <div className="search-wrap" style={{ maxWidth: 240 }}>
              <span className="search-icon">⌕</span>
              <input type="text" placeholder="Search..." value={searchTerm} onChange={e => setSearchTerm(e.target.value)} className="search-input" />
              {searchTerm && <button className="search-clear" onClick={() => setSearchTerm("")}>✕</button>}
            </div>
            <span className="section-count-tag">{filtered.length} ENTRIES</span>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>Application</th><th>Analyst</th><th>Risk Level</th><th>Score</th><th>Vulns</th><th>Status</th><th>Date</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr><td colSpan={8}><div className="table-empty"><div style={{ fontSize: 32, marginBottom: 8 }}>◎</div>No completed results yet</div></td></tr>
              ) : (
                filtered.map((s) => {
                  const riskClass = getRiskClass(s.risk_level);
                  const barColor  = riskClass === "critical" ? "var(--accent-red)" : riskClass === "high" ? "var(--accent-orange)" : riskClass === "medium" ? "var(--accent-yellow)" : "var(--accent-green)";
                  return (
                    <tr key={s.id}>
                      <td>
                        <div className="app-cell">
                          <span className="app-icon">{String(s.app_name || "").toLowerCase().endsWith(".ipa") ? "🍎" : "🤖"}</span>
                          <div>
                            <div className="app-name">{s.app_name || s.filename || "Unknown"}</div>
                            <div style={{ fontSize: 10, color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>#{s.id}</div>
                          </div>
                        </div>
                      </td>
                      <td><span style={{ fontSize: 12, color: "var(--text-secondary)" }}>{s.user?.name || s.user?.email || "—"}</span></td>
                      <td><span className={`risk-badge risk-badge--${riskClass}`}>{s.risk_level || "LOW"}</span></td>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <div style={{ flex: 1, height: 4, background: "var(--bg-input)", borderRadius: 2, overflow: "hidden", minWidth: 60 }}>
                            <div style={{ height: "100%", width: `${Math.min(100, s.risk_score ?? 0)}%`, background: barColor, borderRadius: 2 }} />
                          </div>
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: "var(--text-primary)", flexShrink: 0 }}>{s.risk_score ?? 0}</span>
                        </div>
                      </td>
                      <td><span className={`vuln-count ${(s.vulnerabilities_count || 0) >= 10 ? "high-count" : ""}`}>{s.vulnerabilities_count ?? 0}</span></td>
                      <td><span className={`status-badge status-badge--${s.status || "pending"}`}>{s.status || "pending"}</span></td>
                      <td><span className="date-cell">{s.created_at ? new Date(s.created_at).toLocaleString() : "—"}</span></td>
                      <td>
                        <div className="row-actions">
                          <button className="action-btn action-btn--view" onClick={() => setViewingScan({ id: s.id })} title="View Scan Result">View</button>
                          <button className="action-btn action-btn--delete" onClick={() => setDeleteTarget(s)} title="Delete scan">Delete</button>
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