import React, { useEffect, useState, useRef, useCallback } from "react";
import { useNavigate, useParams, useLocation } from "react-router-dom";
import "../styles/AdminUserDetail.css";
import api from "../../api/api";

const PROCESSING_STATUSES = new Set(["pending", "queued", "processing", "uploaded", "running", "scanning"]);

// ── Poll fast (1 s) so deleted scans disappear immediately ───────
const POLL_INTERVAL = 1000;

export default function AdminUserDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const location = useLocation();

  const [user, setUser]                   = useState(null);
  const [scans, setScans]                 = useState([]);
  const [loading, setLoading]             = useState(true);
  const [lastUpdated, setLastUpdated]     = useState(null);
  const [selectedScan, setSelectedScan]   = useState(null);
  const [scanDetail, setScanDetail]       = useState({});
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [generatingPdf, setGeneratingPdf] = useState(false);
  const pollRef        = useRef(null);
  const autoSelectedRef = useRef(false);

  const loadUserDetail = useCallback(async () => {
    try {
      const scansRes = await api.get(`/admin/users/${id}/scans`);

      // Backend now returns a plain array (not paginated) so all scans are present.
      // Shape: { user: {...}, data: [...scans] }
      const rawData  = scansRes?.data?.data;
      const allScans = Array.isArray(rawData)
        ? rawData                          // plain array — new shape
        : (rawData?.data || []);           // paginator fallback (old shape)

      const embedded = scansRes?.data?.user || null;

      setScans(allScans);
      setUser(embedded || { id, name: "User #" + id, email: "—", role: "user", created_at: null });
      setLastUpdated(new Date());

      // If the currently selected scan was deleted, deselect it
      setSelectedScan(prev => {
        if (!prev) return null;
        return allScans.find(s => s.id === prev.id) ? prev : null;
      });
    } catch (e) {
      console.error(e);
      setUser(null);
      setScans([]);
    } finally {
      setLoading(false);
    }
  }, [id]);

  const selectScan = useCallback(async (scan) => {
    if (PROCESSING_STATUSES.has((scan.status || "").toLowerCase())) return;
    setSelectedScan(scan);
    setLoadingDetail(true);
    try {
      const res  = await api.get(`/admin/scans/${scan.id}`);
      const data = res?.data?.data || res?.data || {};
      const vulns = data.vulnerabilities || [];
      setScanDetail(prev => ({ ...prev, [scan.id]: { vulns, raw: data } }));
    } catch {
      setScanDetail(prev => ({ ...prev, [scan.id]: { vulns: [], raw: {} } }));
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    loadUserDetail();
    pollRef.current = setInterval(loadUserDetail, POLL_INTERVAL);

    // ── Instantly re-fetch when a scan is deleted from Scan History ──
    const onScanDeleted = () => loadUserDetail();
    window.addEventListener("scanDeleted", onScanDeleted);

    return () => {
      clearInterval(pollRef.current);
      window.removeEventListener("scanDeleted", onScanDeleted);
    };
  }, [loadUserDetail]);

  // Auto-open a specific scan if navigated here with state.scanId
  useEffect(() => {
    const incomingScanId = location.state?.scanId;
    if (!incomingScanId || autoSelectedRef.current || scans.length === 0) return;
    const target = scans.find(s => s.id === incomingScanId);
    if (target) {
      autoSelectedRef.current = true;
      selectScan(target);
    }
  }, [scans, location.state?.scanId, selectScan]);

  // ── PDF export ────────────────────────────────────────────────────
  const generatePDF = () => {
    if (!selectedScan) return;
    setGeneratingPdf(true);
    const detail = scanDetail[selectedScan.id] || {};
    const vulns  = detail.vulns || [];
    generatePrintPDF(selectedScan, vulns, user);
  };

  const generatePrintPDF = (scan, vulns, user) => {
    const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    vulns.forEach(v => { const s = v.severity?.toUpperCase(); if (sevCounts[s] !== undefined) sevCounts[s]++; });

    const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8"/>
<title>Security Report — ${scan.app_name || scan.filename}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Rajdhani:wght@400;600;700&family=Share+Tech+Mono&display=swap');
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Rajdhani', sans-serif; background: #fff; color: #111; font-size: 12px; }
  .page { padding: 32px 40px; }
  .header { background: #050810; color: #e8f0fe; padding: 28px 32px; border-radius: 8px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-start; }
  .header-left h1 { font-size: 24px; font-weight: 700; letter-spacing: 0.05em; color: #00d4ff; }
  .header-left .sub { font-family: 'Share Tech Mono', monospace; font-size: 10px; color: #8899bb; letter-spacing: 0.2em; margin-top: 4px; }
  .header-right { text-align: right; font-family: 'Share Tech Mono', monospace; font-size: 10px; color: #8899bb; line-height: 1.8; }
  .meta-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 24px; }
  .meta-card { border: 1px solid #e0e8ff; border-radius: 8px; padding: 16px; }
  .meta-card h3 { font-size: 10px; letter-spacing: 0.15em; color: #8899bb; text-transform: uppercase; margin-bottom: 10px; font-family: 'Share Tech Mono', monospace; }
  .meta-row { display: flex; justify-content: space-between; margin-bottom: 6px; font-size: 12px; }
  .meta-row .label { color: #666; } .meta-row .val { font-weight: 600; font-family: 'Share Tech Mono', monospace; }
  .sev-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .sev-card { border-radius: 8px; padding: 14px; text-align: center; }
  .sev-card.critical { background: #fff0f2; border: 1px solid #ffb3bf; }
  .sev-card.high     { background: #fff8e6; border: 1px solid #ffd680; }
  .sev-card.medium   { background: #fffce6; border: 1px solid #ffe680; }
  .sev-card.low      { background: #edfff5; border: 1px solid #80ffb3; }
  .sev-card .count { font-size: 32px; font-weight: 700; line-height: 1; }
  .sev-card.critical .count { color: #e02040; } .sev-card.high .count { color: #c06000; }
  .sev-card.medium .count   { color: #907000; } .sev-card.low .count  { color: #006830; }
  .sev-card .label { font-size: 10px; letter-spacing: 0.12em; font-family: 'Share Tech Mono', monospace; color: #555; text-transform: uppercase; margin-top: 4px; }
  .section-title { font-size: 13px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: #050810; border-bottom: 2px solid #00d4ff; padding-bottom: 6px; margin-bottom: 14px; }
  .vuln-item { border: 1px solid #e0e8ff; border-radius: 6px; padding: 12px 14px; margin-bottom: 10px; page-break-inside: avoid; }
  .sev-badge { font-size: 9px; font-family: 'Share Tech Mono', monospace; padding: 2px 8px; border-radius: 3px; font-weight: 700; }
  .sev-badge.CRITICAL { background: #ffe0e6; color: #c0002a; } .sev-badge.HIGH   { background: #fff0d0; color: #a05000; }
  .sev-badge.MEDIUM   { background: #fffccc; color: #806000; } .sev-badge.LOW    { background: #e0fff0; color: #006030; }
  .vuln-title { font-size: 13px; font-weight: 700; color: #111; }
  .vuln-desc, .vuln-rec { font-size: 11px; color: #444; line-height: 1.5; }
  .vuln-rec { margin-top: 6px; color: #006830; }
  .footer { margin-top: 32px; border-top: 1px solid #e0e8ff; padding-top: 14px; display: flex; justify-content: space-between; font-family: 'Share Tech Mono', monospace; font-size: 9px; color: #aaa; }
  @media print { body { background: #fff; } .page { padding: 0; } }
</style>
</head>
<body><div class="page">
  <div class="header">
    <div class="header-left"><h1>⬡ VULNSCANNER</h1><div class="sub">MOBILE APPLICATION SECURITY ASSESSMENT REPORT</div></div>
    <div class="header-right">
      <div>Report ID: VS-${scan.id}-${Date.now().toString(36).toUpperCase()}</div>
      <div>Date: ${new Date().toLocaleDateString("en-US", { year:"numeric", month:"long", day:"2-digit" })}</div>
      <div>Analyst: ${user?.name || "Admin"}</div>
      <div>Classification: CONFIDENTIAL</div>
    </div>
  </div>
  <div class="meta-grid">
    <div class="meta-card"><h3>Application Details</h3>
      <div class="meta-row"><span class="label">Filename</span><span class="val">${scan.app_name || scan.filename || "Unknown"}</span></div>
      <div class="meta-row"><span class="label">File Size</span><span class="val">${scan.file_size ? (scan.file_size / 1048576).toFixed(2) + " MB" : "—"}</span></div>
      <div class="meta-row"><span class="label">Platform</span><span class="val">${String(scan.app_name || "").endsWith(".ipa") ? "iOS (IPA)" : "Android (APK)"}</span></div>
      <div class="meta-row"><span class="label">Scan Date</span><span class="val">${scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}</span></div>
    </div>
    <div class="meta-card"><h3>Risk Assessment</h3>
      <div class="meta-row"><span class="label">Risk Level</span><span class="val">${scan.risk_level || "—"}</span></div>
      <div class="meta-row"><span class="label">Risk Score</span><span class="val">${scan.risk_score ?? "—"} / 100</span></div>
      <div class="meta-row"><span class="label">Total Vulnerabilities</span><span class="val">${vulns.length}</span></div>
      <div class="meta-row"><span class="label">Analyst</span><span class="val">${user?.name || "—"} (${user?.email || ""})</span></div>
    </div>
  </div>
  <div class="sev-grid">
    <div class="sev-card critical"><div class="count">${sevCounts.CRITICAL}</div><div class="label">CRITICAL</div></div>
    <div class="sev-card high">    <div class="count">${sevCounts.HIGH}</div>    <div class="label">HIGH</div>    </div>
    <div class="sev-card medium">  <div class="count">${sevCounts.MEDIUM}</div>  <div class="label">MEDIUM</div>  </div>
    <div class="sev-card low">     <div class="count">${sevCounts.LOW}</div>     <div class="label">LOW</div>     </div>
  </div>
  <div class="section-title">Vulnerability Findings</div>
  ${vulns.length === 0
    ? '<p style="color:#999;font-size:12px;">No vulnerabilities detected.</p>'
    : vulns.map(v => `
  <div class="vuln-item">
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;">
      <span class="sev-badge ${v.severity?.toUpperCase() || "LOW"}">${v.severity?.toUpperCase() || "LOW"}</span>
      <span class="vuln-title">${v.title || v.name || "Unnamed"}</span>
    </div>
    <div class="vuln-desc">${v.description || ""}</div>
    ${v.recommendation ? `<div class="vuln-rec">✔ ${v.recommendation}</div>` : ""}
  </div>`).join("")}
  <div class="footer">
    <span>VULNSCANNER · CONFIDENTIAL SECURITY REPORT</span>
    <span>Generated: ${new Date().toISOString()}</span>
    <span>Total Findings: ${vulns.length}</span>
  </div>
</div></body></html>`;

    const win = window.open("", "_blank");
    win.document.write(html);
    win.document.close();
    setTimeout(() => { win.print(); }, 500);
    setGeneratingPdf(false);
  };

  // ── Helpers ───────────────────────────────────────────────────────
  const getRiskClassByLevel = (riskLevel) => {
    const l = (riskLevel || "").toUpperCase();
    if (l === "CRITICAL") return "critical";
    if (l === "HIGH")     return "high";
    if (l === "MEDIUM")   return "medium";
    return "low";
  };

  const getSevClass = (sev) => `sev-${String(sev || "").toLowerCase()}`;

  const completedScans = scans.filter(s => !PROCESSING_STATUSES.has((s.status || "").toLowerCase()));
  const totalVulns     = completedScans.reduce((a, s) => a + (s.vulnerabilities_count || 0), 0);
  const criticalCnt    = completedScans.filter(s => (s.risk_level || "").toUpperCase() === "CRITICAL").length;

  const currentVulns = selectedScan ? (scanDetail[selectedScan.id]?.vulns || []) : [];
  const sevCounts    = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  currentVulns.forEach(v => { const s = v.severity?.toUpperCase(); if (sevCounts[s] !== undefined) sevCounts[s]++; });

  if (loading) return (
    <div className="detail-page">
      <div className="page-loading"><div className="loading-spinner" /><span>Loading profile...</span></div>
    </div>
  );

  if (!user) return (
    <div className="detail-page">
      <button className="detail-back" onClick={() => navigate("/admin/users")}>← BACK TO USERS</button>
      <div className="page-loading"><div style={{ fontSize: 32 }}>⚠</div><span>USER NOT FOUND</span></div>
    </div>
  );

  return (
    <div className="detail-page">
      <button className="detail-back" onClick={() => navigate("/admin/users")}>← BACK TO USERS</button>

      {/* Profile */}
      <div className="detail-profile">
        <div className="detail-avatar-wrap">
          <div className="detail-avatar">{user.name?.[0]?.toUpperCase() || "U"}</div>
        </div>
        <div className="detail-profile-info">
          <div className="detail-profile-name">{user.name || "Unknown"}</div>
          <div className="detail-profile-email">{user.email}</div>
          <div className="detail-profile-meta">
            <span className={`role-badge role-badge--${user.role}`}>{user.role}</span>
            <span className="detail-joined">
              JOINED {user.created_at
                ? new Date(user.created_at).toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" }).toUpperCase()
                : "—"}
            </span>
            {lastUpdated && (
              <span style={{ fontSize: 11, color: "#30d158", fontFamily: "monospace" }}>
                🟢 LIVE · {lastUpdated.toLocaleTimeString()}
              </span>
            )}
          </div>
        </div>
        <div className="detail-profile-stats">
          <div className="dstat">
            <span className="dstat-val">{completedScans.length}</span>
            <span className="dstat-label">
              Done
              {scans.length > completedScans.length && (
                <span style={{ display: "block", fontSize: 9, color: "#8D99AE" }}>
                  /{scans.length} total
                </span>
              )}
            </span>
          </div>
          <div className="dstat"><span className="dstat-val red">{criticalCnt}</span><span className="dstat-label">Critical</span></div>
          <div className="dstat"><span className="dstat-val orange">{totalVulns}</span><span className="dstat-label">Vulns</span></div>
        </div>
      </div>

      {/* Split layout */}
      <div className="detail-split">

        {/* Left: scan list */}
        <div className="detail-left">
          <div className="detail-section-head">
            <h2>All Scans</h2>
            <span className="section-count-tag">
              {completedScans.length} DONE
              {scans.length > completedScans.length && ` / ${scans.length} TOTAL`}
            </span>
          </div>
          <div className="scan-list">
            {scans.length === 0 ? (
              <div className="scan-empty">No scans for this user yet.</div>
            ) : (
              scans.map(scan => {
                const isIpa        = String(scan.app_name || "").toLowerCase().endsWith(".ipa");
                const isSelected   = selectedScan?.id === scan.id;
                const isInProgress = PROCESSING_STATUSES.has((scan.status || "").toLowerCase());
                return (
                  <div
                    key={scan.id}
                    className={`scan-item ${isSelected ? "selected" : ""}`}
                    onClick={() => selectScan(scan)}
                    style={{ opacity: isInProgress ? 0.6 : 1, cursor: isInProgress ? "default" : "pointer" }}
                  >
                    <div className="scan-item-icon">{isIpa ? "🍎" : "🤖"}</div>
                    <div className="scan-item-body">
                      <div className="scan-item-name">{scan.app_name || scan.filename || "Unknown"}</div>
                      <div className="scan-item-meta">
                        {isInProgress ? (
                          <span style={{ fontSize: 11, color: "#ffd60a", fontWeight: 600 }}>⏳ Scanning…</span>
                        ) : (
                          <>
                            <span className={`risk-badge risk-badge--${getRiskClassByLevel(scan.risk_level)}`}>
                              {scan.risk_level} · {scan.risk_score ?? 0}
                            </span>
                            <span className="scan-item-vulns">{scan.vulnerabilities_count || 0} vulns</span>
                          </>
                        )}
                        <span className="scan-item-date">
                          {scan.created_at
                            ? new Date(scan.created_at).toLocaleDateString("en-US", { month: "short", day: "numeric" })
                            : "—"}
                        </span>
                      </div>
                    </div>
                    <div className="scan-item-arrow">
                      {isInProgress ? "⏳" : isSelected ? "◀" : "▶"}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: scan detail */}
        <div className="detail-right">
          {!selectedScan ? (
            <div className="detail-right-empty">
              <div className="detail-right-empty-icon">◎</div>
              <div>Select a scan from the left to view results</div>
              <div className="detail-right-empty-sub">
                Click any completed scan to see vulnerability details and generate a PDF report
              </div>
            </div>
          ) : (
            <>
              <div className="report-header">
                <div className="report-header-left">
                  <div className="report-eyebrow">SCAN REPORT</div>
                  <div className="report-title">{selectedScan.app_name || selectedScan.filename}</div>
                  <div className="report-date">
                    Scanned {selectedScan.created_at ? new Date(selectedScan.created_at).toLocaleString() : "—"}
                  </div>
                </div>
                <button
                  className={`btn-pdf ${generatingPdf ? "loading" : ""}`}
                  onClick={generatePDF}
                  disabled={generatingPdf || loadingDetail}
                >
                  {generatingPdf
                    ? <><span className="pdf-spinner" />Generating...</>
                    : <><span>⬇</span> Export PDF</>}
                </button>
              </div>

              <div className="report-sev-grid">
                {[["CRITICAL","red"],["HIGH","orange"],["MEDIUM","yellow"],["LOW","green"]].map(([s, c]) => (
                  <div key={s} className={`report-sev-card ${c}`}>
                    <div className="report-sev-count">{sevCounts[s] || 0}</div>
                    <div className="report-sev-label">{s}</div>
                  </div>
                ))}
              </div>

              <div className="report-risk-bar">
                <div className="report-risk-bar-label">
                  <span>Risk Score</span>
                  <span className={`risk-badge risk-badge--${getRiskClassByLevel(selectedScan.risk_level)}`}>
                    {selectedScan.risk_level} · {selectedScan.risk_score ?? 0}/100
                  </span>
                </div>
                <div className="report-risk-track">
                  <div
                    className={`report-risk-fill ${getRiskClassByLevel(selectedScan.risk_level)}`}
                    style={{ width: `${Math.min(100, selectedScan.risk_score || 0)}%` }}
                  />
                </div>
              </div>

              <div className="report-vulns-head">
                <h3>Vulnerabilities</h3>
                <span className="section-count-tag">{currentVulns.length} FOUND</span>
              </div>

              {loadingDetail ? (
                <div className="page-loading" style={{ minHeight: 120 }}>
                  <div className="loading-spinner" /><span>Loading results...</span>
                </div>
              ) : currentVulns.length === 0 ? (
                <div className="scan-empty">No vulnerabilities found for this scan.</div>
              ) : (
                <div className="report-vuln-list">
                  {currentVulns.map((v, i) => (
                    <div key={v.id || i} className={`report-vuln-item ${getSevClass(v.severity)}`}>
                      <div className="report-vuln-header">
                        <span className={`vuln-sev-badge ${getSevClass(v.severity)}`}>{v.severity || "INFO"}</span>
                        <span className="report-vuln-title">{v.title || v.name || "Unnamed"}</span>
                        {v.owasp && <span className="report-vuln-owasp">{v.owasp}</span>}
                      </div>
                      {v.description    && <div className="report-vuln-desc">{v.description}</div>}
                      {v.recommendation && <div className="report-vuln-rec"><span className="rec-icon">✔</span> {v.recommendation}</div>}
                      <div className="report-vuln-meta">
                        {v.cwe_id           && <span className="vmeta-tag">CWE: {v.cwe_id}</span>}
                        {v.cvss_score       && <span className="vmeta-tag">CVSS: {v.cvss_score}</span>}
                        {v.affected_component && <span className="vmeta-tag">{v.affected_component}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}