import React, { useRef, useState, useCallback, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import "../styles/AdminUpload.css";
import api from "../../api/api";

const formatBytes = (bytes) => {
  if (!bytes) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
};

const POLL_INTERVAL = 1500;

// Phase 4 (scoring) caps at 88% — only jumps to 100% when backend confirms DONE
const SCAN_PHASES = [
  { key: "uploading",   label: "Uploading File",         icon: "📤", pct: 10 },
  { key: "decompiling", label: "Decompiling APK",        icon: "🔓", pct: 30 },
  { key: "extracting",  label: "Extracting Source Code", icon: "📂", pct: 50 },
  { key: "analyzing",   label: "Analyzing Patterns",     icon: "🔍", pct: 70 },
  { key: "scoring",     label: "Computing Risk Score",   icon: "⚖️",  pct: 88 },
  { key: "done",        label: "Scan Complete",          icon: "✅", pct: 100 },
];

const STATUS_PROCESSING = new Set(["pending", "queued", "processing", "uploaded", "running", "scanning"]);

export default function AdminUpload() {
  const navigate = useNavigate();
  const fileRef            = useRef(null);
  const abortControllerRef = useRef(null);
  const pollRef            = useRef(null);
  const phaseTimerRef      = useRef(null);
  const scanDoneRef        = useRef(false);

  const [activeTab, setActiveTab]           = useState("file");
  const [file, setFile]                     = useState(null);
  const [dragOver, setDragOver]             = useState(false);
  const [uploading, setUploading]           = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [error, setError]                   = useState("");
  const [githubUrl, setGithubUrl]           = useState("");
  const [githubLoading, setGithubLoading]   = useState(false);

  // Scanning state
  const [scanning, setScanning]       = useState(false);
  const [scanId, setScanId]           = useState(null);
  const [scanFileName, setScanFileName] = useState("");
  const [currentPhase, setCurrentPhase] = useState(0);

  const fileIsIpa = (file?.name || scanFileName || "").toLowerCase().endsWith(".ipa");

  useEffect(() => {
    return () => {
      clearInterval(pollRef.current);
      clearTimeout(phaseTimerRef.current);
    };
  }, []);

  // ── Poll backend — ONLY set 100% when backend confirms DONE ─────
  const startPolling = (id) => {
    scanDoneRef.current = false;
    clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const res    = await api.get(`/scan/${id}`);
        const record = res?.data?.record;
        if (!record) return;
        const isDone = !STATUS_PROCESSING.has((record.status || "").toLowerCase());
        if (isDone && !scanDoneRef.current) {
          scanDoneRef.current = true;
          clearInterval(pollRef.current);
          clearTimeout(phaseTimerRef.current);
          setCurrentPhase(5); // → 100%
          setTimeout(() => {
            navigate("/admin/history", { state: { openScanId: id } });
          }, 900);
        }
      } catch (e) { console.error("Poll error:", e); }
    }, POLL_INTERVAL);
  };

  // ── Phase animation — stuck at 88% max until backend done ───────
  const animatePhases = () => {
    let phase = 1;
    const advance = () => {
      if (phase <= 4 && !scanDoneRef.current) {
        setCurrentPhase(phase);
        phase++;
        const delay = 12000 + Math.random() * 6000;
        phaseTimerRef.current = setTimeout(advance, delay);
      }
    };
    phaseTimerRef.current = setTimeout(advance, 4000);
  };

  const beginScanUI = (id, fileName) => {
    setScanId(id);
    setScanFileName(fileName);
    setUploading(false);
    setScanning(true);
    setCurrentPhase(1);
    animatePhases();
    startPolling(id);
  };

  const handleFile = (f) => {
    if (!f) return;
    const ext = f.name.split(".").pop().toLowerCase();
    if (!["apk", "ipa"].includes(ext)) { setError("Only .apk and .ipa files are supported."); return; }
    setError("");
    setFile(f);
  };

  const onDrop     = useCallback((e) => { e.preventDefault(); setDragOver(false); handleFile(e.dataTransfer.files?.[0]); }, []);
  const onDragOver  = (e) => { e.preventDefault(); setDragOver(true); };
  const onDragLeave = () => setDragOver(false);

  const cancelUpload = () => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    clearInterval(pollRef.current);
    clearTimeout(phaseTimerRef.current);
    scanDoneRef.current = false;
    setUploading(false);
    setScanning(false);
    setUploadProgress(0);
    setCurrentPhase(0);
    setScanId(null);
  };

  const startScan = async () => {
    if (!file) { setError("Please select a file first."); return; }
    const controller = new AbortController();
    abortControllerRef.current = controller;
    setUploading(true);
    setError("");
    setUploadProgress(0);
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("filename", file.name);
      form.append("platform", fileIsIpa ? "ios" : "android");
      const res = await api.post("/scan/upload", form, {
        headers: { "Content-Type": "multipart/form-data" },
        onUploadProgress: (evt) => {
          if (!evt.total) return;
          setUploadProgress(Math.round((evt.loaded * 100) / evt.total));
        },
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      const id = res?.data?.scan_id ?? res?.data?.record?.id ?? res?.data?.id;
      if (!id) throw new Error("No scan ID returned from server.");
      beginScanUI(id, file.name);
    } catch (err) {
      if (err?.name === "CanceledError" || err?.name === "AbortError" || err?.code === "ERR_CANCELED") return;
      setError(err?.response?.data?.message || err?.response?.data?.error || err?.message || "Upload failed.");
      setUploading(false);
      setUploadProgress(0);
    }
  };

  const uploadFromGithub = async () => {
    if (!githubUrl.trim()) { setError("Please enter a GitHub URL."); return; }
    if (!githubUrl.includes("github.com")) { setError("Please enter a valid GitHub URL."); return; }
    if (!githubUrl.toLowerCase().endsWith(".apk") && !githubUrl.toLowerCase().endsWith(".ipa")) {
      setError("URL must point to an .apk or .ipa file."); return;
    }
    setGithubLoading(true);
    setError("");
    try {
      const res = await api.post("/scan/upload-github", { github_url: githubUrl });
      const id = res?.data?.scan_id ?? res?.data?.record?.id ?? res?.data?.id;
      if (!id) throw new Error("No scan ID returned from server.");
      const fileName = githubUrl.split("/").pop();
      setGithubLoading(false);
      beginScanUI(id, fileName);
    } catch (err) {
      setError(err?.response?.data?.error || err?.response?.data?.message || err?.message || "Failed to scan from GitHub URL.");
      setGithubLoading(false);
    }
  };

  const activePhase = SCAN_PHASES[currentPhase];

  // ── Scanning UI ───────────────────────────────────────────────────
  if (scanning) {
    return (
      <div className="upload-page" style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center" }}>
        <style>{`
          @keyframes spin    { to { transform: rotate(360deg); } }
          @keyframes pulse   { 0%,100%{opacity:1;transform:scale(1)} 50%{opacity:0.4;transform:scale(0.75)} }
          @keyframes shimmer { 0%{transform:translateX(-100%)} 100%{transform:translateX(200%)} }
        `}</style>

        <div style={{ width: "100%", maxWidth: 680 }}>
          <div className="upload-card">

            {/* Header */}
            <div className="upload-card-head">
              <div>
                <h2>🛡️ Scanning in Progress</h2>
                <p style={{ color: "#ef4444", fontFamily: "Share Tech Mono, monospace", fontSize: 11, marginTop: 2 }}>DO NOT CLOSE THIS PAGE</p>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                <div style={{ width: 8, height: 8, background: "#30d158", borderRadius: "50%", animation: "pulse 1.5s infinite" }} />
                <span style={{ fontSize: 10, color: "#30d158", fontFamily: "monospace", fontWeight: 700, letterSpacing: "0.08em" }}>LIVE</span>
              </div>
            </div>

            <div className="upload-card-body">

              {/* File badge */}
              <div style={{ display: "flex", alignItems: "center", gap: 12, background: "var(--bg-secondary)", border: "1px solid var(--border)", borderRadius: 10, padding: "12px 16px", marginBottom: 20 }}>
                <span style={{ fontSize: 28, flexShrink: 0 }}>{fileIsIpa ? "🍎" : "🤖"}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text-primary)", wordBreak: "break-all" }}>{scanFileName}</div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)", fontFamily: "monospace", marginTop: 2 }}>Scan ID: #{scanId}</div>
                </div>
              </div>

              {/* Current phase highlight */}
              <div style={{ display: "flex", alignItems: "center", gap: 14, background: "rgba(14,165,233,0.06)", border: "1px solid rgba(14,165,233,0.2)", borderRadius: 10, padding: "16px 20px", marginBottom: 14 }}>
                <span style={{ fontSize: 24, flexShrink: 0 }}>{activePhase.icon}</span>
                <span style={{ flex: 1, fontFamily: "var(--font-display, Rajdhani, sans-serif)", fontWeight: 600, fontSize: 15, color: "var(--text-primary)" }}>
                  {activePhase.label}
                </span>
                <span style={{ fontFamily: "Share Tech Mono, monospace", fontSize: 24, fontWeight: 800, color: "var(--accent-blue)" }}>
                  {activePhase.pct}%
                </span>
              </div>

              {/* Progress bar */}
              <div style={{ height: 8, background: "var(--border)", borderRadius: 999, overflow: "hidden", marginBottom: 20, position: "relative" }}>
                <div style={{
                  height: "100%",
                  width: `${activePhase.pct}%`,
                  background: "linear-gradient(90deg, var(--accent-blue, #0ea5e9), #38bdf8)",
                  borderRadius: 999,
                  transition: currentPhase === 5 ? "width 0.6s ease" : "width 1.2s ease",
                  position: "relative",
                  overflow: "hidden",
                }}>
                  <div style={{ position: "absolute", inset: 0, background: "linear-gradient(90deg, transparent 0%, rgba(255,255,255,0.25) 50%, transparent 100%)", animation: "shimmer 1.8s infinite" }} />
                </div>
              </div>

              {/* Phase step list */}
              <div style={{ display: "flex", flexDirection: "column", gap: 7, marginBottom: 20 }}>
                {SCAN_PHASES.slice(0, -1).map((phase, idx) => {
                  const isDone   = idx < currentPhase;
                  const isActive = idx === currentPhase;
                  return (
                    <div key={phase.key} style={{
                      display: "flex", alignItems: "center", gap: 12, padding: "10px 14px",
                      borderRadius: 8, border: "1px solid",
                      borderColor: isDone ? "rgba(48,209,88,0.2)" : isActive ? "rgba(14,165,233,0.3)" : "var(--border, rgba(255,255,255,0.07))",
                      background:  isDone ? "rgba(48,209,88,0.05)" : isActive ? "rgba(14,165,233,0.08)" : "rgba(255,255,255,0.02)",
                      transition: "all 0.3s ease",
                    }}>
                      {/* Dot */}
                      <div style={{
                        width: 24, height: 24, borderRadius: "50%", display: "flex", alignItems: "center", justifyContent: "center",
                        fontSize: 11, fontWeight: 700, flexShrink: 0,
                        background: isDone ? "rgba(48,209,88,0.2)" : isActive ? "rgba(14,165,233,0.2)" : "rgba(255,255,255,0.04)",
                        color: isDone ? "#30d158" : isActive ? "var(--accent-blue, #0ea5e9)" : "var(--text-muted, #7a90aa)",
                        border: `1px solid ${isDone ? "rgba(48,209,88,0.4)" : isActive ? "rgba(14,165,233,0.4)" : "rgba(255,255,255,0.08)"}`,
                      }}>
                        {isDone ? "✓" : isActive
                          ? <span style={{ display: "block", width: 12, height: 12, border: "2px solid rgba(14,165,233,0.3)", borderTopColor: "var(--accent-blue, #0ea5e9)", borderRadius: "50%", animation: "spin 0.7s linear infinite" }} />
                          : <span style={{ fontSize: 10 }}>{idx + 1}</span>
                        }
                      </div>
                      {/* Label */}
                      <span style={{ flex: 1, fontSize: 13, fontWeight: 500,
                        color: isDone ? "#30d158" : isActive ? "var(--text-primary, #e2eaf6)" : "var(--text-muted, #7a90aa)" }}>
                        {phase.icon} {phase.label}
                      </span>
                      {/* Status tag */}
                      {isDone   && <span style={{ fontSize: 11, color: "#30d158", fontFamily: "monospace", fontWeight: 700 }}>Done</span>}
                      {isActive && <span style={{ fontSize: 11, color: "var(--accent-blue, #0ea5e9)", fontFamily: "monospace", fontWeight: 700 }}>Running...</span>}
                    </div>
                  );
                })}
              </div>

              {/* Note */}
              <div style={{ textAlign: "center", fontSize: 12, color: "var(--text-muted, #7a90aa)", padding: "10px 16px", background: "rgba(255,255,255,0.02)", borderRadius: 8, marginBottom: 16, lineHeight: 1.6 }}>
                🔬 Scanning against <strong style={{ color: "var(--text-secondary, #a8b8cc)" }}>90 vulnerability patterns</strong> (OWASP Mobile Top 10)
              </div>

              <button type="button" onClick={cancelUpload} style={{
                width: "100%", background: "transparent",
                border: "1px solid var(--border-accent, rgba(239,68,68,0.3))",
                color: "var(--text-secondary, #a8b8cc)", padding: "11px 14px",
                borderRadius: 7, fontSize: 13, cursor: "pointer",
                fontFamily: "var(--font-body, DM Sans, sans-serif)",
              }}>
                ✕ Cancel Scan
              </button>

            </div>
          </div>
        </div>
      </div>
    );
  }

  // ── Normal Upload UI ──────────────────────────────────────────────
  return (
    <div className="upload-page" style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center" }}>
      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>

      <div className="upload-topbar" style={{ width: "100%", maxWidth: 680 }}>
        <div className="upload-brand">
          <div className="brand-icon">⬆</div>
          <div className="upload-title">
            <h1>Admin Upload</h1>
            <p>VULN·SCANNER · SUBMIT APPLICATION PACKAGE FOR SCANNING</p>
          </div>
        </div>
      </div>

      <div className="upload-card" style={{ width: "100%", maxWidth: 680 }}>
        <div className="upload-card-head">
          <div>
            <h2>Upload File</h2>
            <p>Drag & drop or click to choose a file</p>
          </div>
          <div className="upload-format-tags">
            <span className="format-tag">.APK</span>
            <span className="format-tag">.IPA</span>
          </div>
        </div>

        {/* Tabs */}
        <div className="upload-tabs">
          <button className={`upload-tab ${activeTab === "file" ? "active" : ""}`} onClick={() => { setActiveTab("file"); setError(""); }} type="button">
            📁 Upload File
          </button>
          <button className={`upload-tab ${activeTab === "github" ? "active" : ""}`} onClick={() => { setActiveTab("github"); setError(""); }} type="button">
            🔗 GitHub Link
          </button>
        </div>

        <div className="upload-card-body">

          {/* File Tab */}
          {activeTab === "file" && (
            <>
              {!uploading && (
                <div
                  className={`upload-dropzone ${dragOver ? "drag-over" : ""} ${file ? "has-file" : ""}`}
                  onClick={() => fileRef.current?.click()}
                  onDrop={onDrop} onDragOver={onDragOver} onDragLeave={onDragLeave}
                >
                  <div className="dropzone-icon">{file ? (fileIsIpa ? "🍎" : "🤖") : "📦"}</div>
                  <div className="dropzone-primary">{file ? "File ready — click to replace" : "Drop your APK or IPA here"}</div>
                  <div className="dropzone-secondary">{file ? file.name : "OR CLICK TO BROWSE YOUR FILES"}</div>
                </div>
              )}

              <input ref={fileRef} type="file" accept=".apk,.ipa" style={{ display: "none" }} onChange={(e) => handleFile(e.target.files?.[0] || null)} />

              {uploading && (
                <div style={{ border: "1px solid var(--border)", borderRadius: 10, padding: "20px 18px", background: "var(--bg-secondary)" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 16 }}>
                    <span style={{ fontSize: 24 }}>{fileIsIpa ? "🍎" : "🤖"}</span>
                    <div>
                      <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text-primary)" }}>{file?.name}</div>
                      <div style={{ fontSize: 11, color: "var(--text-muted)", fontFamily: "monospace" }}>{formatBytes(file?.size)}</div>
                    </div>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6, fontSize: 12 }}>
                    <span style={{ color: "var(--text-secondary)" }}>📤 Uploading file</span>
                    <span style={{ fontFamily: "monospace", color: "var(--accent-blue)" }}>{uploadProgress}%</span>
                  </div>
                  <div style={{ height: 4, background: "var(--border)", borderRadius: 2, overflow: "hidden", marginBottom: 12 }}>
                    <div style={{ height: "100%", width: `${uploadProgress}%`, background: "var(--accent-blue)", borderRadius: 2, transition: "width 0.2s" }} />
                  </div>
                  <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 14 }}>⏳ Uploading… scan will start automatically.</div>
                  <button type="button" onClick={cancelUpload} style={{ background: "transparent", border: "1px solid var(--border-accent)", color: "var(--text-secondary)", padding: "7px 16px", borderRadius: 7, fontSize: 12, cursor: "pointer" }}>
                    ✕ Cancel Upload
                  </button>
                </div>
              )}

              {error && (
                <div style={{ marginTop: 12, padding: "11px 14px", borderRadius: 8, fontSize: 13, fontWeight: 500, background: "rgba(239,68,68,0.08)", color: "#f87171", border: "1px solid rgba(239,68,68,0.2)" }}>
                  ⚠️ {error}
                </div>
              )}

              {file && !uploading && (
                <div className="file-info-bar">
                  <div className="file-info-icon">{fileIsIpa ? "🍎" : "🤖"}</div>
                  <div>
                    <div className="file-info-name">{file.name}</div>
                    <div className="file-info-size">{formatBytes(file.size)} · {fileIsIpa ? "iOS APPLICATION" : "ANDROID APPLICATION"}</div>
                  </div>
                  <button className="file-info-clear" onClick={(e) => { e.stopPropagation(); setFile(null); }} title="Remove file">✕</button>
                </div>
              )}

              <div className="upload-actions">
                <button className="btn-ghost" type="button" onClick={() => setFile(null)} disabled={!file || uploading}>Clear</button>
                <button className="btn-primary" type="button" disabled={!file || uploading} onClick={startScan}>
                  {uploading ? "⏳ Uploading..." : "🛡 Start Scan"}
                </button>
              </div>
            </>
          )}

          {/* GitHub Tab */}
          {activeTab === "github" && (
            <>
              <div style={{ display: "flex", alignItems: "center", gap: 10, background: "var(--bg-secondary)", border: "1.5px solid var(--border-accent)", borderRadius: 8, padding: "4px 14px" }}>
                <span style={{ fontSize: 15 }}>🔗</span>
                <input
                  type="url"
                  placeholder="https://github.com/user/repo/blob/main/app.apk"
                  value={githubUrl}
                  onChange={(e) => { setGithubUrl(e.target.value); setError(""); }}
                  disabled={githubLoading}
                  style={{ flex: 1, background: "transparent", border: "none", outline: "none", color: "var(--text-primary)", fontFamily: "Share Tech Mono, monospace", fontSize: 12, padding: "12px 0" }}
                />
              </div>

              <div style={{ marginTop: 12, padding: "12px 14px", background: "rgba(14,165,233,0.04)", border: "1px solid rgba(14,165,233,0.12)", borderRadius: 8, fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.7 }}>
                ℹ️ Paste the GitHub file URL of your <strong style={{ color: "var(--text-primary)" }}>.apk</strong> or <strong style={{ color: "var(--text-primary)" }}>.ipa</strong> file.
                <br />
                Example: <code style={{ background: "rgba(14,165,233,0.08)", padding: "2px 6px", borderRadius: 4, fontSize: 11, color: "var(--accent-blue)", fontFamily: "Share Tech Mono, monospace" }}>https://github.com/user/repo/blob/main/app-debug.apk</code>
              </div>

              {error && (
                <div style={{ marginTop: 12, padding: "11px 14px", borderRadius: 8, fontSize: 13, fontWeight: 500, background: "rgba(239,68,68,0.08)", color: "#f87171", border: "1px solid rgba(239,68,68,0.2)" }}>
                  ⚠️ {error}
                </div>
              )}

              {githubLoading && (
                <div style={{ display: "flex", alignItems: "center", gap: 12, padding: "14px 16px", background: "rgba(14,165,233,0.06)", border: "1px solid rgba(14,165,233,0.2)", borderRadius: 8, marginTop: 14, color: "var(--accent-blue)", fontSize: 13 }}>
                  <div style={{ width: 16, height: 16, border: "2px solid rgba(14,165,233,0.2)", borderTopColor: "var(--accent-blue)", borderRadius: "50%", animation: "spin 0.7s linear infinite", flexShrink: 0 }} />
                  <span>Downloading from GitHub and starting scan...</span>
                </div>
              )}

              {!githubLoading && (
                <div className="upload-actions">
                  <button className="btn-primary" type="button" onClick={uploadFromGithub} disabled={!githubUrl.trim()}>
                    🔍 Scan from GitHub
                  </button>
                </div>
              )}
            </>
          )}

        </div>
      </div>

      <div className="upload-info-strip" style={{ width: "100%", maxWidth: 680 }}>
        <div className="info-chip"><span className="info-chip-icon">🤖</span><div className="info-chip-text"><strong>Android APK</strong><span>SUPPORTED FORMAT</span></div></div>
        <div className="info-chip"><span className="info-chip-icon">🍎</span><div className="info-chip-text"><strong>iOS IPA</strong><span>SUPPORTED FORMAT</span></div></div>
        <div className="info-chip"><span className="info-chip-icon">🔗</span><div className="info-chip-text"><strong>GitHub Link</strong><span>DIRECT URL SCAN</span></div></div>
        <div className="info-chip"><span className="info-chip-icon">🔒</span><div className="info-chip-text"><strong>Secure Analysis</strong><span>FILES SCANNED IN SANDBOX</span></div></div>
      </div>
    </div>
  );
}