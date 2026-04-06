import React, { useRef, useState, useEffect } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import "../styles/UploadScan.css";
import { uploadScan } from "../api/api";
import api from "../api/api";
import { pushNotif, N_TYPE } from "./NotificationBell";

const POLL_INTERVAL = 1500;
const STORAGE_KEY   = "activeScan";

// ── Scan phase definitions ────────────────────────────────────────────────────

const FILE_SCAN_PHASES = [
  { key: "uploading",   label: "Uploading File",         pct: 10  },
  { key: "decompiling", label: "Decompiling APK",        pct: 30  },
  { key: "extracting",  label: "Extracting Source Code", pct: 50  },
  { key: "analyzing",   label: "Analyzing Patterns",     pct: 70  },
  { key: "scoring",     label: "Computing Risk Score",   pct: 88  },
  { key: "done",        label: "Scan Complete",          pct: 100 },
];

const REPO_SCAN_PHASES = [
  { key: "downloading", label: "Downloading Repository", pct: 10  },
  { key: "extracting",  label: "Extracting Source Files",pct: 30  },
  { key: "reading",     label: "Reading Source Code",    pct: 50  },
  { key: "analyzing",   label: "Analyzing Patterns",     pct: 70  },
  { key: "scoring",     label: "Computing Risk Score",   pct: 88  },
  { key: "done",        label: "Scan Complete",          pct: 100 },
];

const STATUS_PROCESSING = new Set([
  "pending", "queued", "processing", "uploaded",
  "running", "scanning", "uploading",
]);

// ── localStorage helpers ──────────────────────────────────────────────────────

function saveActiveScan(data) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(data)); } catch {}
}
function loadActiveScan() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}
function clearActiveScan() {
  try { localStorage.removeItem(STORAGE_KEY); } catch {}
}

// ── Component ─────────────────────────────────────────────────────────────────

export default function UploadScan({ scanProps = {} }) {
  const navigate           = useNavigate();
  const location           = useLocation();
  const locationRef        = useRef(location);
  const fileInputRef       = useRef(null);
  const abortControllerRef = useRef(null);
  const pollRef            = useRef(null);
  const phaseTimerRef      = useRef(null);
  const scanDoneRef        = useRef(false);
  const scanFileNameRef    = useRef("");

  useEffect(() => {
    locationRef.current = location;
  }, [location]);

  // ── State ──
  const [selectedFile, setSelectedFile]     = useState(null);
  const [dragActive, setDragActive]         = useState(false);
  const [uploading, setUploading]           = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [error, setError]                   = useState("");

  const [fileRepoUrl, setFileRepoUrl]       = useState("");
  const [fileRepoStatus, setFileRepoStatus] = useState("idle");
  const [fileRepoMsg, setFileRepoMsg]       = useState("");
  const fileRepoTimerRef                    = useRef(null);

  const [scanId, setScanId]             = useState(null);
  const [scanning, setScanning]         = useState(false);
  const [currentPhase, setCurrentPhase] = useState(0);
  const [scanFileName, setScanFileName] = useState("");
  const [scanType, setScanType]         = useState("file");

  const setScanFileNameWithRef = (name) => {
    scanFileNameRef.current = name;
    setScanFileName(name);
  };

  const SCAN_PHASES = scanType === "repo" ? REPO_SCAN_PHASES : FILE_SCAN_PHASES;

  // ── On mount: restore any in-progress scan from localStorage ─────────────
  useEffect(() => {
    const saved = loadActiveScan();
    if (!saved) return;

    api.get(`/scan/${saved.scanId}`)
      .then((res) => {
        const record = res?.data?.record || res?.data?.data || res?.data;
        if (!record?.status) return;

        const status = (record.status || "").toLowerCase();

        if (!STATUS_PROCESSING.has(status)) {
          clearActiveScan();
          return;
        }

        setScanId(saved.scanId);
        setScanFileName(saved.scanFileName);
        setScanType(saved.scanType);
        setCurrentPhase(saved.currentPhase ?? 1);
        setScanning(true);
        animatePhases(saved.currentPhase ?? 1);
        startPolling(saved.scanId);
      })
      .catch(() => {
        const saved2 = loadActiveScan();
        if (!saved2) return;
        setScanId(saved2.scanId);
        setScanFileName(saved2.scanFileName);
        setScanType(saved2.scanType);
        setCurrentPhase(saved2.currentPhase ?? 1);
        setScanning(true);
        animatePhases(saved2.currentPhase ?? 1);
        startPolling(saved2.scanId);
      });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!scanning || !scanId) return;
    saveActiveScan({ scanId, scanFileName, scanType, currentPhase });
  }, [scanning, scanId, scanFileName, scanType, currentPhase]);

  useEffect(() => {
    return () => {
      clearInterval(pollRef.current);
      clearTimeout(phaseTimerRef.current);
      clearTimeout(fileRepoTimerRef.current);
    };
  }, []);

  const validateFileRepoUrl = async (url) => {
    if (!url.trim()) { setFileRepoStatus("idle"); setFileRepoMsg(""); return; }

    if (!url.startsWith("https://github.com/")) {
      setFileRepoStatus("invalid");
      setFileRepoMsg("Please enter a valid GitHub URL (https://github.com/owner/repo).");
      return;
    }

    const match = url.match(/github\.com\/([^/]+)\/([^/]+)/);
    if (!match) { setFileRepoStatus("invalid"); setFileRepoMsg("Invalid GitHub URL format."); return; }

    const [, owner, repo] = match;
    const cleanRepo = repo.replace(/\/$/, "").split("/")[0];

    setFileRepoStatus("checking");
    setFileRepoMsg("Verifying repository...");

    try {
      const res = await fetch(
        `https://api.github.com/repos/${owner}/${cleanRepo}`,
        { headers: { Accept: "application/vnd.github+json" } }
      );

      if (res.status === 404) {
        setFileRepoStatus("invalid");
        setFileRepoMsg(`Repository "${owner}/${cleanRepo}" not found. Check the URL or make sure it's public.`);
        return;
      }

      if (!res.ok) {
        setFileRepoStatus("warn");
        setFileRepoMsg("Private or inaccessible repo — will be verified during scan.");
        return;
      }

      const repoData = await res.json();
      const branch   = repoData.default_branch || "main";

      setFileRepoStatus("valid");
      setFileRepoMsg(`Repository found — ${owner}/${cleanRepo} @ ${branch}`);
    } catch {
      setFileRepoStatus("warn");
      setFileRepoMsg("Could not verify — you can still proceed.");
    }
  };

  const handleFileRepoUrlChange = (val) => {
    setFileRepoUrl(val);
    setFileRepoStatus("idle");
    setFileRepoMsg("");
    clearTimeout(fileRepoTimerRef.current);
    if (!val.trim()) return;
    fileRepoTimerRef.current = setTimeout(() => validateFileRepoUrl(val.trim()), 800);
  };

  const startPolling = (id) => {
    scanDoneRef.current = false;
    clearInterval(pollRef.current);
    const pollStartTime = new Date().toISOString();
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
          clearActiveScan();
          setCurrentPhase(5);

          const failed = (record.status || "").toLowerCase() === "failed";
          pushNotif({
            type:      failed ? N_TYPE.FAILED : N_TYPE.COMPLETED,
            title:     record.filename || record.app_name || scanFileNameRef.current || "Unknown",
            detail:    failed ? "Scan failed to complete." : "",
            riskLevel: failed ? null : (record.risk_level || null),
            vulnCount: failed ? null : (record.total_vulnerabilities ?? record.vulnerabilities_count ?? null),
            startTime: record.created_at || pollStartTime,
            endTime:   record.updated_at  || record.completed_at || new Date().toISOString(),
          });

          setTimeout(() => {
            const currentPath = locationRef.current?.pathname || "";
            const shouldRedirect = currentPath === "/upload";

            if (shouldRedirect) {
              navigate("/history", { state: { openScanId: id } });
            } else {
              setScanning(false);
              setScanId(null);
              setCurrentPhase(0);
              setScanFileNameWithRef("");
            }
          }, 900);
        }
      } catch (e) { console.error("Poll error:", e); }
    }, POLL_INTERVAL);
  };

  const animatePhases = (startPhase = 1) => {
    let phase = startPhase;
    const advance = () => {
      if (phase <= 4 && !scanDoneRef.current) {
        setCurrentPhase(phase);
        phase++;
        const delay = 12000 + Math.random() * 6000;
        phaseTimerRef.current = setTimeout(advance, delay);
      }
    };
    phaseTimerRef.current = setTimeout(advance, startPhase > 1 ? 100 : 4000);
  };

  const beginScanUI = (id, fileName, type = "file") => {
    setScanId(id);
    setScanFileNameWithRef(fileName);
    setScanType(type);
    setUploading(false);
    setScanning(true);
    setCurrentPhase(1);
    saveActiveScan({ scanId: id, scanFileName: fileName, scanType: type, currentPhase: 1 });
    animatePhases();
    startPolling(id);

    pushNotif({
      type:      N_TYPE.STARTED,
      title:     fileName,
      detail:    `${type === "repo" ? "Repository" : type === "ipa" ? "iOS IPA" : "Android APK"} scan started`,
      startTime: new Date().toISOString(),
    });

    scanProps?.beginScanUI?.(id, fileName);
  };

  const cancelUpload = async () => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    clearInterval(pollRef.current);
    clearTimeout(phaseTimerRef.current);
    clearActiveScan();
    const currentScanId = scanId;
    if (currentScanId) {
      try {
        await api.post(`/scan/${currentScanId}/cancel`);
      } catch (e) { console.error('Cancel error:', e); }
    }
    scanDoneRef.current = false;
    setUploading(false);
    setScanning(false);
    setUploadProgress(0);
    setCurrentPhase(0);
    setScanId(null);
    scanProps?.cancelScan?.();
  };

  const isValidFile = (file) => {
    const name = file?.name?.toLowerCase() || "";
    return name.endsWith(".apk") || name.endsWith(".ipa");
  };

  const handleFile = (file) => {
    if (!file) return;
    if (!isValidFile(file)) { setError("Only .apk or .ipa files are allowed."); setSelectedFile(null); return; }
    setError("");
    setSelectedFile(file);
  };

  const onDrop      = (e) => { e.preventDefault(); setDragActive(false); handleFile(e.dataTransfer.files?.[0]); };
  const onDragOver  = (e) => { e.preventDefault(); setDragActive(true); };
  const onDragLeave = (e) => { e.preventDefault(); setDragActive(false); };

  const uploadToBackend = async () => {
    if (!selectedFile) { setError("Please select a file first."); return; }

    if (!fileRepoUrl.trim()) {
      setError("Please provide the GitHub repository URL for this APK/IPA.");
      return;
    }

    if (fileRepoStatus === "invalid") {
      setError("Please fix the GitHub repository URL before scanning.");
      return;
    }

    if (fileRepoStatus === "checking") {
      setError("Please wait while the repository URL is being verified.");
      return;
    }

    const controller = new AbortController();
    abortControllerRef.current = controller;
    setUploading(true);
    setCurrentPhase(0);
    setError("");
    setUploadProgress(0);
    scanProps?.setScanUploading?.(true);

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);
      formData.append("github_repo_url", fileRepoUrl.trim());

      const res = await uploadScan(formData, (evt) => {
        if (!evt.total) return;
        const pct = Math.round((evt.loaded * 100) / evt.total);
        setUploadProgress(pct);
        scanProps?.setScanUploadProgress?.(pct);
      }, controller.signal);

      if (controller.signal.aborted) return;
      const id = res?.data?.scan_id ?? res?.data?.record?.id ?? res?.data?.id;
      if (!id) throw new Error("No scan ID returned from server.");
      scanProps?.setScanUploading?.(false);
      beginScanUI(id, selectedFile.name, "file");
    } catch (err) {
      if (err?.name === "CanceledError" || err?.name === "AbortError" || err?.code === "ERR_CANCELED") return;
      setError(err?.response?.data?.error || err?.response?.data?.message || err?.message || "Upload failed.");
      setUploading(false);
      setUploadProgress(0);
      scanProps?.setScanUploading?.(false);
    }
  };

  const repoStatusStyle = {
    idle:     { border: "1px solid rgba(255,255,255,0.08)", color: "#a0aaba" },
    checking: { border: "1px solid rgba(0,255,224,0.25)",   color: "#00ffe0" },
    valid:    { border: "1px solid rgba(16,185,129,0.35)",  color: "#10b981" },
    warn:     { border: "1px solid rgba(234,179,8,0.35)",   color: "#eab308" },
    invalid:  { border: "1px solid rgba(255,68,68,0.35)",   color: "#ff6b6b" },
  };

  const canStartScan =
    selectedFile &&
    fileRepoUrl.trim() &&
    fileRepoStatus !== "invalid" &&
    fileRepoStatus !== "checking";

  // ── Scanning UI ───────────────────────────────────────────────────────────
  const activePhase = SCAN_PHASES[currentPhase];
  const isRepo      = scanType === "repo";

  if (scanning) {
    return (
      <div className="uploadPage">
        <div className="uploadContainer">
          <div className="uploadCard scanCard">
            <div className="scanHeader">
              <div>
                <h2 className="scanTitle">Scanning in Progress</h2>
                <p className="scanSub">You can navigate away — scan will continue in the background</p>
              </div>
            </div>

            <div className="scanFileBadge">
              <div className="scanFileInfo">
                <div className="scanFileName">{scanFileName}</div>
                <div className="scanFileId">{isRepo ? "Repository Scan" : "Binary Scan"} · ID #{scanId}</div>
              </div>
              <div className="scanLiveWrap">
                <div className="scanLiveDot" />
                <span className="scanLiveText">LIVE</span>
              </div>
            </div>

            {isRepo && (
              <div className="repoScanBanner">
                Scanning <strong>source code</strong> — Java, Kotlin, Swift, ObjC, XML &amp; configs analyzed.
              </div>
            )}

            <div className="scanPhaseMain">
              <div className="scanPhaseLabel">{activePhase.label}</div>
              <div className="scanPhasePct">{activePhase.pct}%</div>
            </div>

            <div className="scanProgressTrack">
              <div
                className="scanProgressFill"
                style={{
                  width: `${activePhase.pct}%`,
                  transition: currentPhase === 5 ? "width 0.6s ease" : "width 1.2s ease",
                }}
              />
            </div>

            <div className="scanSteps">
              {SCAN_PHASES.slice(0, -1).map((phase, idx) => (
                <div
                  key={phase.key}
                  className={`scanStep ${idx < currentPhase ? "done" : idx === currentPhase ? "active" : "pending"}`}
                >
                  <div className="scanStepDot">
                    {idx < currentPhase
                      ? "✓"
                      : idx === currentPhase
                        ? <span className="scanStepSpinner" />
                        : <span className="scanStepNum">{idx + 1}</span>
                    }
                  </div>
                  <div className="scanStepContent">
                    <span className="scanStepLabel">{phase.label}</span>
                  </div>
                  {idx < currentPhase   && <span className="scanStepDone">Done</span>}
                  {idx === currentPhase && <span className="scanStepRunning">Running...</span>}
                </div>
              ))}
            </div>

            <div className="scanNote">
              Scanning against <strong>111 vulnerability patterns</strong> (OWASP Mobile Top 10)
            </div>

            <button className="cancelBtn" onClick={cancelUpload} type="button">
              Cancel Scan
            </button>
          </div>
        </div>
      </div>
    );
  }

  // ── Upload UI ─────────────────────────────────────────────────────────────
  return (
    <div className="uploadPage">
      <div className="uploadContainer">
        <div className="uploadCard">

          <div className="uploadCardHeader">
            <div>
              <h2 className="uploadTitle">Scan APK / IPA</h2>
              <p className="uploadSub">Upload a file and link its GitHub repository to scan for vulnerabilities.</p>
            </div>
          </div>

          {/* ── Drop Zone ── */}
          {!uploading && (
            <div
              className={`dropZone ${dragActive ? "active" : ""} ${selectedFile ? "hasFile" : ""}`}
              onDrop={onDrop} onDragOver={onDragOver} onDragLeave={onDragLeave}
              onClick={() => fileInputRef.current?.click()}
            >
              <input
                ref={fileInputRef} type="file" accept=".apk,.ipa"
                style={{ display: "none" }}
                onChange={(e) => handleFile(e.target.files?.[0])}
              />
              {!selectedFile ? (
                <div className="dzInner">
                  <div className="dzText">Drop file here</div>
                  <div className="dzHint">.apk or .ipa files only</div>
                </div>
              ) : (
                <div className="fileInfo">
                  <div className="fileDetails">
                    <div className="fileName">{selectedFile.name}</div>
                    <div className="fileSize">{(selectedFile.size / (1024 * 1024)).toFixed(2)} MB</div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ── GitHub Repository URL (REQUIRED) ── */}
          {!uploading && (
            <div style={{ marginTop: 16 }}>
              <div style={{
                display: "flex", alignItems: "center", justifyContent: "space-between",
                marginBottom: 6,
              }}>
                <label style={{ fontSize: 13, fontWeight: 600, color: "#a0aaba" }}>
                  GitHub Repository URL
                </label>
                <span style={{
                  fontSize: 10, fontWeight: 700, color: "#ff6b6b",
                  background: "rgba(255,68,68,0.08)",
                  border: "1px solid rgba(255,68,68,0.22)",
                  borderRadius: 4, padding: "2px 8px", textTransform: "uppercase",
                  letterSpacing: "0.05em",
                }}>Required</span>
              </div>
              <p style={{ fontSize: 12, color: "#606878", marginBottom: 8, lineHeight: 1.5 }}>
                Link the source repo of this APK/IPA so vulnerabilities show{" "}
                <strong style={{ color: "#a0aaba" }}>"View in GitHub →"</strong>{" "}
                buttons pointing to the exact file and line.
              </p>
              <div style={{
                display: "flex", gap: 10, alignItems: "flex-start",
                background: "rgba(234,179,8,0.05)",
                border: "1px solid rgba(234,179,8,0.18)",
                borderRadius: 8, padding: "10px 12px", marginBottom: 8,
              }}>
                <p style={{ fontSize: 12, color: "#cbd5e1", margin: 0, lineHeight: 1.6 }}>
                  <strong style={{ color: "#eab308" }}>Make sure the APK/IPA and the GitHub repository are the same app.</strong>
                  {" "}Linking a mismatched repo will cause vulnerability findings to point to the wrong source files and lines, producing inaccurate results.
                </p>
              </div>
              <div style={{ position: "relative" }}>
                <input
                  type="url"
                  placeholder="https://github.com/your-org/your-app"
                  value={fileRepoUrl}
                  onChange={(e) => handleFileRepoUrlChange(e.target.value)}
                  style={{
                    width: "100%",
                    background: "rgba(255,255,255,0.03)",
                    border: fileRepoUrl.trim()
                      ? repoStatusStyle[fileRepoStatus]?.border
                      : "1px solid rgba(255,68,68,0.28)",
                    borderRadius: 8,
                    padding: "10px 40px 10px 14px",
                    fontSize: 13,
                    color: "#e2e8f0",
                    outline: "none",
                    boxSizing: "border-box",
                    transition: "border-color 0.2s",
                    fontFamily: "inherit",
                  }}
                />
                <div style={{
                  position: "absolute", right: 12, top: "50%", transform: "translateY(-50%)",
                  fontSize: 13, fontWeight: 700,
                  color: repoStatusStyle[fileRepoStatus]?.color || "#606878",
                }}>
                  {fileRepoStatus === "checking" && "..."}
                  {fileRepoStatus === "valid"    && "✓"}
                  {fileRepoStatus === "warn"     && "!"}
                  {fileRepoStatus === "invalid"  && "✕"}
                  {fileRepoStatus === "idle" && !fileRepoUrl.trim() && (
                    <span style={{ color: "#ff6b6b" }}>*</span>
                  )}
                </div>
              </div>

              {fileRepoMsg && (
                <div style={{
                  marginTop: 6, fontSize: 12, lineHeight: 1.5,
                  color: repoStatusStyle[fileRepoStatus]?.color || "#a0aaba",
                }}>
                  {fileRepoMsg}
                </div>
              )}

              {fileRepoStatus === "warn" && fileRepoMsg && (
                <div style={{
                  marginTop: 8, fontSize: 12, color: "#a0aaba",
                  background: "rgba(234,179,8,0.05)",
                  border: "1px solid rgba(234,179,8,0.18)",
                  borderRadius: 6, padding: "8px 12px",
                }}>
                  The repo URL could not be fully verified — you can still proceed and the scanner will try to link findings to GitHub.
                </div>
              )}
            </div>
          )}

          {/* ── Upload progress panel ── */}
          {uploading && (
            <div className="scanningPanel">
              <div className="scanningFileBadge">
                <div>
                  <div className="scanningFileName">{selectedFile?.name}</div>
                  <div className="scanningFileSize">{(selectedFile?.size / (1024 * 1024)).toFixed(2)} MB</div>
                </div>
              </div>
              <div className="phaseBlock">
                <div className="phaseHeader">
                  <span className="phaseLabel">Uploading file</span>
                  <span className="phasePct">{uploadProgress}%</span>
                </div>
                <div className="progressBar">
                  <div className="progressFill" style={{ width: `${uploadProgress}%` }} />
                </div>
                <div className="analysisNote">Uploading — scan will start automatically.</div>
              </div>
              <button className="cancelBtn" type="button" onClick={cancelUpload}>Cancel Upload</button>
            </div>
          )}

          {error && <div className="msg error">{error}</div>}

          {!uploading && (
            <button
              className="uploadBtn"
              type="button"
              onClick={uploadToBackend}
              disabled={!canStartScan}
            >
              Start Scan
            </button>
          )}

        </div>
      </div>
    </div>
  );
}