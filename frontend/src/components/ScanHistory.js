import React, { useState, useEffect, useRef, useCallback } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import api from "../api/api";
import "../styles/ScanHistory.css";
import NotificationBell, { pushNotif, N_TYPE } from "./NotificationBell";

const POLL_INTERVAL = 3000;
const DONE_STATUSES = new Set(["completed", "failed"]);

function getCurrentUserName() {
  try {
    const u = JSON.parse(localStorage.getItem("auth_user") || "null");
    return u?.name || u?.email || "User";
  } catch { return "User"; }
}

// ── GitHub helpers ────────────────────────────────────────────────────────────
const THIRD_PARTY_SEGMENTS = [
  "com/google/","com/android/","androidx/","android/support/",
  "kotlin/","kotlinx/","okhttp3/","retrofit2/","com/squareup/",
  "com/facebook/","io/reactivex/","org/apache/","org/jetbrains/",
  "com/jakewharton/","com/bumptech/","io/grpc/","com/crashlytics/",
  "io/fabric/","com/datadog/","dagger/","javax/","java/lang/","java/util/",
];
const BINARY_EXTENSIONS = [
  ".dex",".so",".jar",".aar",".apk",".class",
  ".bin",".zip",".png",".jpg",".jpeg",".webp",
  ".ttf",".otf",".mp3",".mp4",
];

function isThirdPartyPath(path) {
  if (!path) return false;
  const p = path.replace(/\\/g, "/").toLowerCase();
  if (BINARY_EXTENSIONS.some(ext => p.endsWith(ext))) return true;
  return THIRD_PARTY_SEGMENTS.some(seg => p.includes(seg));
}

function isJadxPath(filePath) {
  if (!filePath) return false;
  const p = filePath.replace(/\\/g, "/");
  return /^jadx\//i.test(p) || /^classes\d*\.dex/i.test(p);
}

function convertToGithubPath(filePath) {
  if (!filePath) return null;
  let path = filePath.replace(/^repo\//, "");
  if (/^jadx\/sources\//.test(path))        path = "app/src/main/java/" + path.replace(/^jadx\/sources\//, "");
  else if (/^jadx\/resources\//.test(path)) path = "app/src/main/res/"  + path.replace(/^jadx\/resources\//, "");
  else if (/^jadx\//.test(path))            path = "app/src/main/java/" + path.replace(/^jadx\//, "");
  else if (/^androidmanifest\.xml$/i.test(path)) path = "app/src/main/AndroidManifest.xml";
  return path;
}

function buildGithubUrl(repoUrl, branch, filePath, lineNumber) {
  if (!repoUrl || !filePath) return null;
  if (isThirdPartyPath(filePath)) return null;
  // JADX/DEX = decompiled APK — never generate GitHub link, line numbers won't match
  if (isJadxPath(filePath)) return null;
  const ghPath = convertToGithubPath(filePath);
  if (!ghPath) return null;
  // Don't append line number for merged/generated manifests
  const isGeneratedFile = /^app\/src\/main\/AndroidManifest\.xml$/i.test(ghPath)
    && !/^androidmanifest\.xml$/i.test(filePath.replace(/^repo\//, ""));
  const line = (lineNumber && !isGeneratedFile) ? `#L${lineNumber}` : "";
  return `${repoUrl}/blob/${branch || "main"}/${ghPath}${line}`;
}

function GitHubBtn({ url }) {
  if (!url) return null;
  return (
    <a href={url} target="_blank" rel="noopener noreferrer" onClick={e => e.stopPropagation()}
      style={{ display:"inline-flex", alignItems:"center", gap:5, background:"#24292e", color:"#fff", borderRadius:6, padding:"4px 10px", fontSize:11, fontWeight:600, textDecoration:"none", whiteSpace:"nowrap", flexShrink:0, border:"1px solid rgba(255,255,255,0.15)" }}>
      <svg width={13} height={13} viewBox="0 0 16 16" fill="currentColor">
        <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
      </svg>
      View in GitHub →
    </a>
  );
}

const completedAt = (scan) => scan.updated_at || scan.completed_at || null;

// ── Severity color map ────────────────────────────────────────────────────────
const SEV_COLOR = {
  CRITICAL: "#E63946",
  HIGH:     "#f97316",
  MEDIUM:   "#eab308",
  LOW:      "#10b981",
};

const SEV_ICON = {
  CRITICAL: "☠",
  HIGH:     "⚠",
  MEDIUM:   "◆",
  LOW:      "●",
};

// ── OWASP Mobile Top 10 label map ─────────────────────────────────────────────
const OWASP_LABELS = {
  M1:  "M1: Improper Platform Usage",
  M2:  "M2: Insecure Data Storage",
  M3:  "M3: Insecure Communication",
  M4:  "M4: Insecure Authentication",
  M5:  "M5: Insufficient Cryptography",
  M6:  "M6: Insecure Authorization",
  M7:  "M7: Client Code Quality",
  M8:  "M8: Code Tampering",
  M9:  "M9: Insecure Data Storage",
  M10: "M10: Extraneous Functionality",
};

function resolveOwaspLabel(cat) {
  if (!cat) return cat;
  const key = cat.match(/^(M\d+)/i)?.[1]?.toUpperCase();
  return (key && OWASP_LABELS[key]) ? OWASP_LABELS[key] : cat;
}

// ── Snippet helpers ───────────────────────────────────────────────────────────
function getVulnKeywords(vulnName) {
  if (!vulnName) return [];
  const name = vulnName.toLowerCase();
  if (name.includes("debuggable"))         return ["android:debuggable=\"true\"", "debuggable"];
  if (name.includes("allowbackup"))        return ["android:allowBackup=\"true\"", "allowBackup"];
  if (name.includes("cleartext"))          return ["cleartextTrafficPermitted", "android:usesCleartextTraffic"];
  if (name.includes("md5"))                return ["MD5"];
  if (name.includes("sha1"))               return ["SHA1", "SHA-1"];
  if (name.includes("http"))               return ["http://"];
  if (name.includes("hardcoded password")) return ["password", "Password"];
  if (name.includes("api key"))            return ["api_key", "apiKey", "API_KEY"];
  if (name.includes("ssl") || name.includes("hostname")) return ["ALLOW_ALL_HOSTNAME", "trustAllCerts", "setHostnameVerifier"];
  if (name.includes("random"))             return ["new Random()", "Math.random()"];
  if (name.includes("exported"))           return ["android:exported=\"true\""];
  if (name.includes("debug log"))          return ["Log.d(", "Log.v(", "Log.i(", "Log.w(", "Log.e("];
  return [];
}

function highlightKeywords(text, keywords) {
  if (!keywords || keywords.length === 0) return [{ text, highlight: false }];
  let parts = [{ text, highlight: false }];
  for (const kw of keywords) {
    const next = [];
    for (const part of parts) {
      if (part.highlight) { next.push(part); continue; }
      const idx = part.text.indexOf(kw);
      if (idx === -1) { next.push(part); continue; }
      if (idx > 0) next.push({ text: part.text.slice(0, idx), highlight: false });
      next.push({ text: kw, highlight: true });
      const rest = part.text.slice(idx + kw.length);
      if (rest) next.push({ text: rest, highlight: false });
    }
    parts = next;
  }
  return parts;
}

function normalizeSnippet(codeSnippet) {
  if (!codeSnippet) return [];
  if (Array.isArray(codeSnippet)) {
    return codeSnippet.map(row => ({
      line:          row.line,
      content:       row.content ?? "",
      is_vulnerable: row.is_vulnerable ?? false,
    }));
  }
  if (typeof codeSnippet === "string") {
    return codeSnippet.split("\n").map(line => {
      const isVuln = line.startsWith("▶");
      const match  = line.match(/[▶\s]\s*(\d+)\s*\|\s?(.*)/);
      return {
        line:          match ? parseInt(match[1], 10) : null,
        content:       match ? match[2] : line,
        is_vulnerable: isVuln,
      };
    }).filter(row => row.line !== null);
  }
  return [];
}

// ── APK Decompiled Source Modal ───────────────────────────────────────────────
function ApkSourceModal({ vuln, onClose }) {
  const filePath    = vuln.file_path || vuln.file || "";
  const displayPath = filePath
    .replace(/^repo\//, "")
    .replace(/^jadx\/sources\//, "")
    .replace(/^jadx\/resources\//, "")
    .replace(/^jadx\//, "");
  const sev      = (vuln.severity || "LOW").toUpperCase();
  const sevColor = SEV_COLOR[sev] || "#E63946";
  const rows     = normalizeSnippet(vuln.code_snippet);
  const keywords = getVulnKeywords(vuln.name || vuln.title);
  const resolvedLine = vuln.line_number
    ?? rows.find(r => r.is_vulnerable)?.line
    ?? null;

  useEffect(() => {
    const handleKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [onClose]);

  return (
    <div
      onClick={onClose}
      style={{
        position:"fixed", inset:0,
        background:"rgba(0,0,0,0.85)",
        backdropFilter:"blur(4px)",
        zIndex:3000,
        display:"flex", alignItems:"center", justifyContent:"center",
        padding:20,
      }}
    >
      <div
        onClick={e => e.stopPropagation()}
        style={{
          background:"#13191f",
          border:"1px solid rgba(255,255,255,0.10)",
          borderTop:"3px solid #f97316",
          borderRadius:14,
          width:"100%", maxWidth:780,
          maxHeight:"88vh",
          display:"flex", flexDirection:"column",
          overflow:"hidden",
          boxShadow:"0 25px 60px rgba(0,0,0,0.8)",
        }}
      >
        {/* Header */}
        <div style={{
          padding:"18px 22px",
          borderBottom:"1px solid rgba(255,255,255,0.07)",
          display:"flex", alignItems:"flex-start", gap:12, flexShrink:0,
        }}>
          <div style={{
            width:38, height:38, borderRadius:9,
            background:"rgba(249,115,22,0.15)",
            border:"1px solid rgba(249,115,22,0.35)",
            display:"flex", alignItems:"center", justifyContent:"center",
            fontSize:20, flexShrink:0,
          }}>
            📦
          </div>
          <div style={{ flex:1, minWidth:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:8, flexWrap:"wrap", marginBottom:5 }}>
              <span style={{
                fontSize:11, fontWeight:700, color:"#f97316",
                background:"rgba(249,115,22,0.12)",
                border:"1px solid rgba(249,115,22,0.35)",
                borderRadius:5, padding:"2px 9px",
              }}>
                📦 APK Scan — Decompiled Source
              </span>
              <span style={{
                fontSize:11, fontWeight:700, color:sevColor,
                background:sevColor+"22", border:`1px solid ${sevColor}44`,
                borderRadius:5, padding:"2px 9px",
              }}>
                {SEV_ICON[sev]} {sev}
              </span>
            </div>
            <div style={{ fontSize:15, fontWeight:700, color:"#e2e8f0", wordBreak:"break-word", marginBottom:3 }}>
              {vuln.title || vuln.name || "View Decompiled Source"}
            </div>
            {displayPath && (
              <div style={{ fontSize:11, color:"#64748b", fontFamily:"monospace" }}>
                📄 {displayPath}
                {resolvedLine && (
                  <span style={{ color:"#E63946", marginLeft:8, fontWeight:700 }}>line {resolvedLine}</span>
                )}
              </div>
            )}
          </div>
          <button
            onClick={onClose}
            style={{
              background:"rgba(255,255,255,0.07)", border:"1px solid rgba(255,255,255,0.10)",
              borderRadius:6, color:"#94a3b8", fontSize:16,
              width:32, height:32, cursor:"pointer",
              display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0,
            }}
            onMouseEnter={e => e.currentTarget.style.background="rgba(255,255,255,0.13)"}
            onMouseLeave={e => e.currentTarget.style.background="rgba(255,255,255,0.07)"}
          >✕</button>
        </div>

        {/* Body */}
        <div style={{ overflowY:"auto", padding:"18px 22px", flex:1 }}>
          {/* Why APK-only explanation */}
          <div style={{
            background:"linear-gradient(135deg,rgba(249,115,22,0.07),rgba(234,88,12,0.05))",
            border:"1px solid rgba(249,115,22,0.25)",
            borderRadius:10, padding:"13px 16px", marginBottom:18,
          }}>
            <div style={{ fontSize:12, fontWeight:700, color:"#fb923c", marginBottom:8, display:"flex", alignItems:"center", gap:6 }}>
              <span>⚠️</span><span>Why is this APK-only?</span>
            </div>
            <div style={{ fontSize:12, color:"#94a3b8", lineHeight:1.7 }}>
              This vulnerability was found in <strong style={{ color:"#e2e8f0" }}>decompiled bytecode</strong> — code
              extracted from the compiled APK binary using JADX.
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:6, marginTop:10 }}>
              {[
                { icon:"🔍", text:"The source shown below is JADX-decompiled Java, not your original Kotlin/Java source." },
                { icon:"📏", text:"Line numbers may not match your actual source files — they reflect the decompiled output." },
                { icon:"📦", text:"This code may come from a bundled library or generated file not visible in your repository." },
                { icon:"✅", text:"The vulnerability is still real — fix it in your original source at the equivalent location." },
              ].map((item, i) => (
                <div key={i} style={{ display:"flex", gap:10, alignItems:"flex-start" }}>
                  <span style={{ fontSize:13, flexShrink:0, marginTop:1 }}>{item.icon}</span>
                  <span style={{ fontSize:12, color:"#94a3b8", lineHeight:1.6 }}>{item.text}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Code snippet */}
          {rows.length > 0 ? (
            <div>
              <div style={{ fontSize:11, fontWeight:700, color:"#475569", textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:8 }}>
                Decompiled Source
              </div>
              <div style={{
                borderRadius:8, overflow:"hidden",
                border:"1px solid rgba(230,57,70,0.25)",
                background:"#0d1117",
                fontFamily:"'JetBrains Mono','Fira Code','Courier New',monospace",
              }}>
                <div style={{
                  background:"rgba(230,57,70,0.10)",
                  borderBottom:"1px solid rgba(230,57,70,0.20)",
                  padding:"7px 14px",
                  display:"flex", alignItems:"center", gap:8, flexWrap:"wrap",
                }}>
                  <span style={{ fontSize:11, color:"#93c5fd", fontWeight:600, wordBreak:"break-all", flex:1 }}>
                    {displayPath}
                  </span>
                  {resolvedLine && (
                    <span style={{
                      display:"inline-flex", alignItems:"center", gap:5,
                      fontSize:11, color:"#fff", background:"#E63946",
                      borderRadius:5, padding:"3px 10px", fontWeight:800,
                      whiteSpace:"nowrap", boxShadow:"0 0 8px rgba(230,57,70,0.5)",
                    }}>
                      ⚠ Line {resolvedLine}
                    </span>
                  )}
                </div>
                <div style={{ overflowX:"auto", padding:"10px 0" }}>
                  {rows.map((row, idx) => {
                    const parts = row.is_vulnerable
                      ? highlightKeywords(row.content, keywords)
                      : [{ text: row.content, highlight: false }];
                    return (
                      <div key={idx} style={{
                        display:"flex", alignItems:"flex-start",
                        padding:"1px 14px",
                        background: row.is_vulnerable ? "rgba(230,57,70,0.12)" : "transparent",
                        borderLeft: row.is_vulnerable ? "3px solid #E63946" : "3px solid transparent",
                        minWidth:"max-content",
                      }}>
                        <span style={{
                          fontSize:11, lineHeight:1.7,
                          color: row.is_vulnerable ? "#E63946" : "#3d444d",
                          userSelect:"none", minWidth:32, textAlign:"right",
                          marginRight:12, flexShrink:0,
                        }}>
                          {row.line ?? ""}
                        </span>
                        <span style={{
                          fontSize:12, lineHeight:1.7,
                          color: row.is_vulnerable ? "#fca5a5" : "#8b949e",
                          whiteSpace:"pre", userSelect:"text",
                        }}>
                          {parts.map((p, pi) =>
                            p.highlight ? (
                              <mark key={pi} style={{
                                background:"#E63946", color:"#fff",
                                borderRadius:3, padding:"0 3px",
                                fontWeight:800, boxShadow:"0 0 6px rgba(230,57,70,0.6)",
                              }}>{p.text}</mark>
                            ) : (
                              <span key={pi}>{p.text}</span>
                            )
                          )}
                        </span>
                        {row.is_vulnerable && resolvedLine && (
                          <span style={{
                            marginLeft:12, fontSize:10, color:"#fff",
                            background:"#E63946", borderRadius:4,
                            padding:"1px 8px", whiteSpace:"nowrap",
                            alignSelf:"center", fontWeight:800,
                          }}>
                            ⚠ line {resolvedLine}
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          ) : (
            <div style={{
              background:"rgba(255,255,255,0.02)", border:"1px solid rgba(255,255,255,0.07)",
              borderRadius:8, padding:"20px", textAlign:"center",
              color:"#475569", fontSize:13, fontStyle:"italic",
            }}>
              ⚠ Code preview not available for this compiled binary source.
            </div>
          )}
        </div>

        {/* Footer */}
        <div style={{
          padding:"14px 22px",
          borderTop:"1px solid rgba(255,255,255,0.07)",
          display:"flex", justifyContent:"space-between", alignItems:"center", gap:10, flexShrink:0,
        }}>
          <span style={{ fontSize:11, color:"#475569" }}>
            💡 Decompiled via JADX — fix in your original source
          </span>
          <button
            onClick={onClose}
            style={{
              background:"rgba(255,255,255,0.05)", border:"1px solid rgba(255,255,255,0.10)",
              borderRadius:7, color:"#94a3b8", fontSize:13, padding:"8px 20px",
              cursor:"pointer", fontWeight:600,
            }}
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

// ── APK-only badge (clickable) ────────────────────────────────────────────────
function ApkOnlyBadge({ onClick }) {
  return (
    <span
      onClick={e => { e.stopPropagation(); onClick && onClick(); }}
      title="Click to view decompiled source"
      style={{
        display:"inline-flex", alignItems:"center", gap:4,
        fontSize:11, fontWeight:700,
        color:"#f97316",
        background:"rgba(249,115,22,0.10)",
        border:"1px solid rgba(249,115,22,0.35)",
        borderRadius:6, padding:"4px 10px",
        whiteSpace:"nowrap", flexShrink:0,
        cursor:"pointer",
        transition:"background 0.15s, border-color 0.15s",
        userSelect:"none",
      }}
      onMouseEnter={e => {
        e.currentTarget.style.background = "rgba(249,115,22,0.20)";
        e.currentTarget.style.borderColor = "rgba(249,115,22,0.60)";
      }}
      onMouseLeave={e => {
        e.currentTarget.style.background = "rgba(249,115,22,0.10)";
        e.currentTarget.style.borderColor = "rgba(249,115,22,0.35)";
      }}
    >
      📦 APK only · View Source →
    </span>
  );
}

// ── AI How to Fix Modal ───────────────────────────────────────────────────────
function HowToFixModal({ vuln, onClose }) {
  const [loading, setLoading] = useState(true);
  const [fixText, setFixText] = useState("");
  const [error,   setError]   = useState(null);

  const parseSections = (text) => {
    const sections = [];
    const sectionRegex = /##\s+(.+)\n([\s\S]*?)(?=\n##\s+|$)/g;
    let match;
    while ((match = sectionRegex.exec(text)) !== null) {
      sections.push({ title: match[1].trim(), content: match[2].trim() });
    }
    return sections.length > 0 ? sections : [{ title: "Fix Suggestion", content: text }];
  };

  const renderContent = (content) => {
    const parts = content.split(/(```[\w]*\n[\s\S]*?```)/g);
    return parts.map((part, idx) => {
      const codeMatch = part.match(/```([\w]*)\n([\s\S]*?)```/);
      if (codeMatch) {
        return (
          <div key={idx} style={{ background:"#0d1117", border:"1px solid rgba(255,255,255,0.10)", borderRadius:8, overflow:"hidden", marginTop:10 }}>
            {codeMatch[1] && (
              <div style={{ background:"rgba(255,255,255,0.04)", padding:"4px 12px", fontSize:10, color:"#475569", borderBottom:"1px solid rgba(255,255,255,0.07)", fontFamily:"monospace" }}>
                {codeMatch[1]}
              </div>
            )}
            <pre style={{ margin:0, padding:"12px 14px", fontSize:12, color:"#e2e8f0", fontFamily:"'JetBrains Mono','Fira Code','Courier New',monospace", overflowX:"auto", lineHeight:1.6, whiteSpace:"pre" }}>
              {codeMatch[2]}
            </pre>
          </div>
        );
      }
      if (!part.trim()) return null;
      const lines = part.split("\n").filter(l => l.trim());
      return (
        <div key={idx} style={{ marginTop:8 }}>
          {lines.map((line, li) => {
            const numMatch = line.match(/^(\d+)\.\s+(.+)/);
            if (numMatch) {
              return (
                <div key={li} style={{ display:"flex", gap:10, marginBottom:6, alignItems:"flex-start" }}>
                  <span style={{ background:"rgba(230,57,70,0.15)", color:"#E63946", borderRadius:4, padding:"1px 7px", fontSize:11, fontWeight:700, flexShrink:0, marginTop:1 }}>
                    {numMatch[1]}
                  </span>
                  <span style={{ fontSize:13, color:"#94a3b8", lineHeight:1.6 }}>{numMatch[2]}</span>
                </div>
              );
            }
            return <p key={li} style={{ fontSize:13, color:"#94a3b8", lineHeight:1.7, margin:"4px 0" }}>{line}</p>;
          })}
        </div>
      );
    });
  };

  const sectionIcons = {
    "Why This Is Dangerous": "☠️",
    "How to Fix":            "🔧",
    "Fixed Code Example":    "✅",
    "Additional Notes":      "📝",
  };
  const sectionColors = {
    "Why This Is Dangerous": { bg:"rgba(230,57,70,0.07)",  border:"rgba(230,57,70,0.20)",  title:"#E63946" },
    "How to Fix":            { bg:"rgba(59,130,246,0.07)", border:"rgba(59,130,246,0.20)", title:"#60a5fa" },
    "Fixed Code Example":    { bg:"rgba(16,185,129,0.07)", border:"rgba(16,185,129,0.20)", title:"#10b981" },
    "Additional Notes":      { bg:"rgba(255,255,255,0.03)",border:"rgba(255,255,255,0.08)",title:"#94a3b8" },
  };

  useEffect(() => {
    const fetchFix = async () => {
      setLoading(true);
      setError(null);
      try {
        const payload = {
          title:        vuln.title       || vuln.name  || "Unknown Vulnerability",
          severity:     vuln.severity    || "UNKNOWN",
          description:  vuln.description || "",
          owasp:        vuln.owasp       || "",
          cwe_id:       vuln.cwe_id      || "",
          file_path:    vuln.file_path   || vuln.file  || "",
          line_number:  vuln.line_number || "",
          code_snippet: vuln.code_snippet || "",
        };
        const token = localStorage.getItem("mobile_token") || "";
        const res = await fetch("/api/fix-suggestion", {
          method:  "POST",
          headers: {
            "Content-Type": "application/json",
            "Accept":       "application/json",
            ...(token ? { "Authorization": `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to generate fix.");
        setFixText(data.fix || "No suggestion returned.");
      } catch (err) {
        setError(err.message || "An unexpected error occurred.");
      } finally {
        setLoading(false);
      }
    };
    fetchFix();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vuln.title]);

  const sev      = (vuln.severity || "LOW").toUpperCase();
  const sevColor = SEV_COLOR[sev] || "#E63946";
  const sections = fixText ? parseSections(fixText) : [];

  return (
    <div
      onClick={onClose}
      style={{
        position:"fixed", inset:0,
        background:"rgba(0,0,0,0.80)",
        backdropFilter:"blur(4px)",
        zIndex:2000,
        display:"flex", alignItems:"center", justifyContent:"center",
        padding:20,
      }}
    >
      <div
        onClick={e => e.stopPropagation()}
        style={{
          background:"#13191f",
          border:`1px solid rgba(255,255,255,0.10)`,
          borderTop:`3px solid ${sevColor}`,
          borderRadius:14,
          width:"100%", maxWidth:720,
          maxHeight:"88vh",
          display:"flex", flexDirection:"column",
          overflow:"hidden",
          boxShadow:"0 25px 60px rgba(0,0,0,0.7)",
        }}
      >
        {/* Header */}
        <div style={{ padding:"18px 22px", borderBottom:"1px solid rgba(255,255,255,0.07)", display:"flex", alignItems:"flex-start", gap:12, flexShrink:0 }}>
          <div style={{ width:36, height:36, borderRadius:8, background:sevColor+"22", border:`1px solid ${sevColor}44`, display:"flex", alignItems:"center", justifyContent:"center", fontSize:18, flexShrink:0 }}>
            🔧
          </div>
          <div style={{ flex:1, minWidth:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:8, flexWrap:"wrap", marginBottom:4 }}>
              <span style={{ fontSize:11, fontWeight:700, color:sevColor, background:sevColor+"22", border:`1px solid ${sevColor}44`, borderRadius:4, padding:"2px 8px" }}>
                {sev}
              </span>
              <span style={{ fontSize:11, color:"#475569" }}>AI-Powered Fix</span>
            </div>
            <div style={{ fontSize:15, fontWeight:700, color:"#e2e8f0", wordBreak:"break-word" }}>
              {vuln.title || vuln.name || "Vulnerability Fix"}
            </div>
            {(vuln.file_path || vuln.file) && (
              <div style={{ fontSize:11, color:"#475569", fontFamily:"monospace", marginTop:3 }}>
                📄 {(vuln.file_path || vuln.file).replace(/^repo\//, "").replace(/^jadx\/sources\//, "")}
                {vuln.line_number && <span style={{ color:"#E63946", marginLeft:6 }}>line {vuln.line_number}</span>}
              </div>
            )}
          </div>
          <button
            onClick={onClose}
            style={{ background:"rgba(255,255,255,0.07)", border:"1px solid rgba(255,255,255,0.10)", borderRadius:6, color:"#94a3b8", fontSize:16, width:32, height:32, cursor:"pointer", display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0 }}
          >✕</button>
        </div>

        {/* Body */}
        <div style={{ overflowY:"auto", padding:"20px 22px", flex:1 }}>
          {loading && (
            <div style={{ display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:16, padding:"48px 0" }}>
              <div style={{ width:48, height:48, borderRadius:"50%", border:"3px solid rgba(255,255,255,0.06)", borderTop:`3px solid ${sevColor}`, animation:"spin 0.8s linear infinite" }} />
              <div style={{ textAlign:"center" }}>
                <div style={{ fontSize:14, color:"#e2e8f0", fontWeight:600, marginBottom:4 }}>Generating AI Fix...</div>
                <div style={{ fontSize:12, color:"#475569" }}>Analyzing vulnerability and crafting a fix</div>
              </div>
              <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
            </div>
          )}

          {!loading && error && (
            <div style={{ background:"rgba(230,57,70,0.08)", border:"1px solid rgba(230,57,70,0.25)", borderRadius:10, padding:20, textAlign:"center" }}>
              <div style={{ fontSize:28, marginBottom:10 }}>⚠️</div>
              <div style={{ fontSize:14, color:"#E63946", fontWeight:600, marginBottom:6 }}>Failed to Generate Fix</div>
              <div style={{ fontSize:12, color:"#94a3b8", lineHeight:1.6 }}>{error}</div>
            </div>
          )}

          {!loading && !error && sections.length > 0 && (
            <div style={{ display:"flex", flexDirection:"column", gap:14 }}>
              {sections.map((section, idx) => {
                const colors = sectionColors[section.title] || sectionColors["Additional Notes"];
                const icon   = sectionIcons[section.title]  || "📌";
                return (
                  <div key={idx} style={{ background:colors.bg, border:`1px solid ${colors.border}`, borderRadius:10, padding:"14px 16px" }}>
                    <div style={{ fontSize:12, fontWeight:700, color:colors.title, textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:10, display:"flex", alignItems:"center", gap:6 }}>
                      <span>{icon}</span><span>{section.title}</span>
                    </div>
                    {renderContent(section.content)}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Footer */}
        <div style={{ padding:"14px 22px", borderTop:"1px solid rgba(255,255,255,0.07)", display:"flex", justifyContent:"flex-end", gap:10, flexShrink:0 }}>
          <button onClick={onClose} style={{ background:"rgba(255,255,255,0.05)", border:"1px solid rgba(255,255,255,0.10)", borderRadius:7, color:"#94a3b8", fontSize:13, padding:"8px 20px", cursor:"pointer", fontWeight:600 }}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

// ── Code Snippet Viewer ───────────────────────────────────────────────────────
function CodeSnippet({ filePath, lineNumber, codeSnippet, vulnName, githubUrl }) {
  if (!codeSnippet && !filePath) return null;
  const rows     = normalizeSnippet(codeSnippet);
  const keywords = getVulnKeywords(vulnName);
  const resolvedLineNumber = lineNumber
    ?? rows.find(r => r.is_vulnerable)?.line
    ?? null;

  return (
    <div style={{ marginTop:12, borderRadius:8, overflow:"hidden", border:"1px solid rgba(230,57,70,0.25)", background:"#0d1117", fontFamily:"'JetBrains Mono','Fira Code','Courier New',monospace" }}>
      {filePath && (
        <div style={{ background:"rgba(230,57,70,0.10)", borderBottom:"1px solid rgba(230,57,70,0.20)", padding:"7px 14px", display:"flex", alignItems:"center", gap:8, flexWrap:"wrap" }}>
          <span style={{ fontSize:12, color:"#e2e8f0" }}>📄</span>
          <span style={{ fontSize:11, color:"#93c5fd", fontWeight:600, wordBreak:"break-all" }}>{filePath}</span>
          <div style={{ marginLeft:"auto", display:"flex", alignItems:"center", gap:6, flexWrap:"wrap" }}>
            {resolvedLineNumber && (
              <span style={{ display:"inline-flex", alignItems:"center", gap:5, fontSize:11, color:"#fff", background:"#E63946", borderRadius:5, padding:"3px 10px", fontWeight:800, whiteSpace:"nowrap", boxShadow:"0 0 8px rgba(230,57,70,0.5)" }}>
                ⚠ Line {resolvedLineNumber}
              </span>
            )}
            {!githubUrl && (
              <span style={{ display:"inline-flex", alignItems:"center", gap:4, fontSize:10, fontWeight:700, color:"#f97316", background:"rgba(249,115,22,0.10)", border:"1px solid rgba(249,115,22,0.30)", borderRadius:5, padding:"3px 8px", whiteSpace:"nowrap" }}>
                📦 APK decompiled
              </span>
            )}
          </div>
        </div>
      )}
      {rows.length > 0 ? (
        <div style={{ overflowX:"auto", padding:"10px 0" }}>
          {rows.map((row, idx) => {
            const parts = row.is_vulnerable
              ? highlightKeywords(row.content, keywords)
              : [{ text: row.content, highlight: false }];
            return (
              <div key={idx} style={{ display:"flex", alignItems:"flex-start", padding:"1px 14px", background:row.is_vulnerable?"rgba(230,57,70,0.12)":"transparent", borderLeft:row.is_vulnerable?"3px solid #E63946":"3px solid transparent", minWidth:"max-content" }}>
                <span style={{ fontSize:11, lineHeight:1.7, color:row.is_vulnerable?"#E63946":"#3d444d", userSelect:"none", minWidth:32, textAlign:"right", marginRight:12, flexShrink:0 }}>
                  {row.line ?? ""}
                </span>
                <span style={{ fontSize:12, lineHeight:1.7, color:row.is_vulnerable?"#fca5a5":"#8b949e", whiteSpace:"pre", userSelect:"text" }}>
                  {parts.map((p, pi) =>
                    p.highlight ? (
                      <mark key={pi} style={{ background:"#E63946", color:"#fff", borderRadius:3, padding:"0 3px", fontWeight:800, boxShadow:"0 0 6px rgba(230,57,70,0.6)" }}>{p.text}</mark>
                    ) : (
                      <span key={pi}>{p.text}</span>
                    )
                  )}
                </span>
                {row.is_vulnerable && resolvedLineNumber && (
                  <span style={{ marginLeft:12, fontSize:10, color:"#fff", background:"#E63946", borderRadius:4, padding:"1px 8px", whiteSpace:"nowrap", alignSelf:"center", fontWeight:800 }}>
                    ⚠ line {resolvedLineNumber}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <div style={{ padding:"10px 14px", color:"#3d444d", fontSize:11, fontStyle:"italic" }}>
          ⚠ Code preview not available for compiled binary sources.
        </div>
      )}
    </div>
  );
}

// ── PDF Export ────────────────────────────────────────────────────────────────
const exportToPDF = async (scan) => {
  if (!window.jspdf) {
    await new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js";
      script.onload = resolve; script.onerror = reject;
      document.head.appendChild(script);
    });
  }
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ orientation:"portrait", unit:"mm", format:"a4" });
  const results   = scan.results ?? {};
  const vulns     = results.vulnerabilities ?? [];
  const summary   = results.summary ?? {};
  const sevCounts = summary.severity_counts ?? {};
  const pageW = 210, margin = 16;
  let y = 0;
  const checkPage = (needed = 12) => { if (y + needed > 272) { doc.addPage(); y = 20; } };
  const hex = (h) => [parseInt(h.slice(1,3),16), parseInt(h.slice(3,5),16), parseInt(h.slice(5,7),16)];
  const riskColor = (l) => ({ CRITICAL:"#ff4444", HIGH:"#f97316", MEDIUM:"#eab308", LOW:"#10b981" }[l] ?? "#8D99AE");
  const scanCompletedAt = completedAt(scan);

  doc.setFillColor(10,10,15); doc.rect(0,0,210,64,"F");
  doc.setFillColor(...hex(riskColor(scan.risk_level))); doc.rect(0,0,5,64,"F");
  doc.setFont("helvetica","bold"); doc.setFontSize(22); doc.setTextColor(241,250,238);
  doc.text("VULNERABILITY SCAN REPORT", margin+4, 20);
  doc.setFontSize(13); doc.setTextColor(180,190,210);
  doc.text(scan.filename || scan.app_name || "Unknown App", margin+4, 31);
  doc.setFontSize(8.5); doc.setTextColor(120,130,150);
  doc.text(`Scan ID: #${scan.id}`, margin+4, 40);
  doc.text(`Started:   ${formatDateFull(scan.created_at)}`, margin+4, 47);
  doc.text(`Completed: ${formatDateFull(scanCompletedAt)}`, margin+4, 53);
  doc.text(`Duration:  ${formatDuration(scan.created_at, scanCompletedAt)}`, margin+4, 59);
  const riskLvl = scan.risk_level ?? "LOW";
  doc.setFillColor(...hex(riskColor(riskLvl)));
  doc.roundedRect(pageW-margin-38,14,38,18,3,3,"F");
  doc.setFont("helvetica","bold"); doc.setFontSize(10); doc.setTextColor(10,10,15);
  doc.text(riskLvl, pageW-margin-19, 24, {align:"center"});
  doc.setFontSize(7); doc.text("RISK LEVEL", pageW-margin-19, 29, {align:"center"});
  y = 74;

  doc.setFillColor(20,20,28); doc.roundedRect(margin, y, pageW-margin*2, 32, 4, 4, "F");
  const stats = [
    { l:"Total Vulns", v: scan.total_vulnerabilities ?? 0 },
    { l:"Critical",    v: sevCounts.CRITICAL ?? 0 },
    { l:"High",        v: sevCounts.HIGH ?? 0 },
    { l:"Medium",      v: sevCounts.MEDIUM ?? 0 },
    { l:"Low",         v: sevCounts.LOW ?? 0 },
    { l:"Risk Score",  v: scan.risk_score ?? 0 },
  ];
  const colW = (pageW - margin*2) / stats.length;
  stats.forEach((s, i) => {
    const cx = margin + i * colW + colW/2;
    doc.setFont("helvetica","bold"); doc.setFontSize(16); doc.setTextColor(241,250,238);
    doc.text(String(s.v), cx, y+14, {align:"center"});
    doc.setFontSize(7); doc.setTextColor(120,130,150);
    doc.text(s.l.toUpperCase(), cx, y+24, {align:"center"});
  });
  y += 42;

  if (vulns.length > 0) {
    checkPage(16);
    doc.setFont("helvetica","bold"); doc.setFontSize(11); doc.setTextColor(180,190,210);
    doc.text("VULNERABILITIES", margin, y); y += 8;
    doc.setDrawColor(40,40,55); doc.setLineWidth(0.3); doc.line(margin, y, pageW-margin, y); y += 6;
    vulns.forEach((v) => {
      checkPage(24);
      const sevColors = { CRITICAL:[255,68,68], HIGH:[249,115,22], MEDIUM:[234,179,8], LOW:[16,185,129] };
      const [r,g,b] = sevColors[v.severity] ?? [141,153,174];
      doc.setFillColor(r,g,b); doc.roundedRect(margin, y, 22, 7, 2, 2, "F");
      doc.setFont("helvetica","bold"); doc.setFontSize(7); doc.setTextColor(10,10,15);
      doc.text(v.severity ?? "LOW", margin+11, y+4.8, {align:"center"});
      doc.setFont("helvetica","bold"); doc.setFontSize(10); doc.setTextColor(240,244,255);
      doc.text(v.title ?? v.name ?? "", margin+26, y+5);
      if (v.cwe_id) { doc.setFontSize(8); doc.setTextColor(120,130,150); doc.text(v.cwe_id, pageW-margin-20, y+5); }
      y += 10;
      if (v.description) {
        checkPage(10);
        doc.setFont("helvetica","normal"); doc.setFontSize(8.5); doc.setTextColor(140,150,165);
        const lines = doc.splitTextToSize(v.description, pageW - margin*2 - 4);
        lines.slice(0,2).forEach(ln => { doc.text(ln, margin+2, y); y += 5; });
      }
      y += 4;
      doc.setDrawColor(30,30,40); doc.setLineWidth(0.2); doc.line(margin, y, pageW-margin, y); y += 4;
    });
  }
  const safeName = (scan.filename || scan.app_name || "scan").replace(/[^a-z0-9]/gi, "_");
  doc.save(`VulnReport_${safeName}_${scan.id}.pdf`);
};

// ── Date helpers ──────────────────────────────────────────────────────────────
function formatDateFull(d) {
  if (!d) return "—";
  return new Date(d).toLocaleString("en-US", { month:"short", day:"numeric", year:"numeric", hour:"2-digit", minute:"2-digit", second:"2-digit" });
}
function formatDateShort(d) {
  if (!d) return "—";
  return new Date(d).toLocaleDateString("en-US", { month:"short", day:"numeric", year:"numeric" });
}
function formatTime(d) {
  if (!d) return "—";
  return new Date(d).toLocaleTimeString("en-US", { hour:"2-digit", minute:"2-digit", second:"2-digit" });
}
function formatDuration(start, end) {
  if (!start || !end) return "—";
  const diff = Math.round((new Date(end) - new Date(start)) / 1000);
  if (diff < 60) return `${diff}s`;
  const m = Math.floor(diff / 60), s = diff % 60;
  return s > 0 ? `${m}m ${s}s` : `${m}m`;
}
function formatSize(bytes) {
  if (!bytes) return "—";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

// ── Repo Scan Banner ──────────────────────────────────────────────────────────
function RepoScanBanner() {
  const [expanded, setExpanded] = useState(false);
  const reasons = [
    { icon:"📦", title:"Third-party library code",      detail:"An APK bundles every dependency inside it — OkHttp, Retrofit, Firebase SDK, and more. The scanner reads ALL of that compiled code. Your repo only has your own source files, so vulnerabilities inside library code won't appear in a repo scan." },
    { icon:"⚙️", title:"Compiled & generated files",    detail:"At build time, Android generates BuildConfig.java, R.java, and a merged AndroidManifest.xml that combines your manifest with every library's. These files don't exist in your repo but sometimes contain hardcoded values only visible after compilation." },
    { icon:"🔍", title:"DEX bytecode string extraction", detail:"APK scans extract every printable string from compiled DEX bytecode — including strings built by concatenation or constructed at runtime. Source code scanners can only see what's literally written in your .java/.kt files." },
    { icon:"🔓", title:"JADX decompilation",             detail:"APK scans run JADX to decompile bytecode back into readable Java, sometimes revealing code paths and constants that look different from the original Kotlin source — or that don't exist in source at all." },
  ];
  return (
    <div style={{ background:"linear-gradient(135deg,#1a2332 0%,#1e2a3a 100%)", border:"1px solid #2d4a6e", borderLeft:"3px solid #3b82f6", borderRadius:10, padding:"14px 18px", marginBottom:18, fontFamily:"inherit" }}>
      <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", gap:12, flexWrap:"wrap" }}>
        <div style={{ display:"flex", alignItems:"center", gap:10 }}>
          <div style={{ width:34, height:34, background:"rgba(59,130,246,0.15)", borderRadius:8, display:"flex", alignItems:"center", justifyContent:"center", fontSize:16, flexShrink:0 }}>🔬</div>
          <div>
            <div style={{ color:"#93c5fd", fontWeight:600, fontSize:13 }}>Source Code Scan</div>
            <div style={{ color:"#475569", fontSize:11, marginTop:2 }}>Results may differ from an APK upload of the same app</div>
          </div>
        </div>
        <button onClick={() => setExpanded(v => !v)} style={{ background:"rgba(59,130,246,0.10)", border:"1px solid rgba(59,130,246,0.30)", borderRadius:6, color:"#60a5fa", fontSize:11, padding:"5px 12px", cursor:"pointer", whiteSpace:"nowrap" }}>
          {expanded ? "Hide ▲" : "Why? ▼"}
        </button>
      </div>
      <div style={{ display:"flex", alignItems:"flex-start", gap:8, marginTop:10, background:"rgba(251,191,36,0.06)", border:"1px solid rgba(251,191,36,0.15)", borderRadius:7, padding:"9px 12px", fontSize:12, color:"#94a3b8", lineHeight:1.5 }}>
        <span style={{ flexShrink:0, marginTop:1 }}>💡</span>
        <span>For the most complete scan, <strong style={{ color:"#fbbf24" }}>upload the compiled APK directly</strong>. Repo scans find most vulnerabilities but compiled APKs reveal additional issues from bundled libraries and generated code.</span>
      </div>
      {expanded && (
        <div style={{ marginTop:14, borderTop:"1px solid rgba(255,255,255,0.06)", paddingTop:14 }}>
          <div style={{ color:"#e2e8f0", fontWeight:600, fontSize:12, marginBottom:12 }}>Why repo scans and APK scans will never be 100% identical</div>
          <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(200px,1fr))", gap:8, marginBottom:14 }}>
            {reasons.map((r, i) => (
              <div key={i} style={{ background:"rgba(255,255,255,0.03)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:8, padding:12 }}>
                <div style={{ fontSize:18, marginBottom:5 }}>{r.icon}</div>
                <div style={{ color:"#cbd5e1", fontWeight:600, fontSize:11, marginBottom:5 }}>{r.title}</div>
                <div style={{ color:"#475569", fontSize:11, lineHeight:1.6 }}>{r.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Severity Donut ────────────────────────────────────────────────────────────
function SeverityDonut({ sevCounts, total }) {
  if (!total) return null;
  const data = [
    { key:"CRITICAL", color:"#ff6b6b", val: sevCounts.CRITICAL ?? 0 },
    { key:"HIGH",     color:"#f97316", val: sevCounts.HIGH ?? 0 },
    { key:"MEDIUM",   color:"#eab308", val: sevCounts.MEDIUM ?? 0 },
    { key:"LOW",      color:"#10b981", val: sevCounts.LOW ?? 0 },
  ].filter(d => d.val > 0);
  const size = 88, r = 30, cx = size/2, cy = size/2;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  const slices = data.map(d => {
    const pct = d.val / total;
    const dash = pct * circumference;
    const slice = { ...d, dash, offset };
    offset += dash;
    return slice;
  });
  return (
    <div className="severity-donut">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="rgba(255,255,255,0.04)" strokeWidth="12" />
        {slices.map(s => (
          <circle key={s.key} cx={cx} cy={cy} r={r} fill="none"
            stroke={s.color} strokeWidth="12"
            strokeDasharray={`${s.dash} ${circumference - s.dash}`}
            strokeDashoffset={-s.offset + circumference * 0.25}
          />
        ))}
        <text x={cx} y={cy+1} textAnchor="middle" dominantBaseline="middle" fill="#F0F4FF" fontSize="15" fontWeight="900">{total}</text>
        <text x={cx} y={cy+13} textAnchor="middle" dominantBaseline="middle" fill="#606878" fontSize="6" fontWeight="700" letterSpacing="0.5">VULNS</text>
      </svg>
      <div className="severity-donut__legend">
        {data.map(d => (
          <div key={d.key} className="severity-donut__item">
            <span className="severity-donut__dot" style={{ background: d.color }} />
            <span className="severity-donut__label">{d.key}</span>
            <span className="severity-donut__val">{d.val}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Timeline Row ──────────────────────────────────────────────────────────────
function TimelineRow({ scan }) {
  const done = completedAt(scan);
  return (
    <div className="scan-timeline">
      <div className="scan-timeline__item">
        <span className="scan-timeline__icon">🕐</span>
        <div>
          <div className="scan-timeline__label">Started</div>
          <div className="scan-timeline__date">{formatDateShort(scan.created_at)}</div>
          <div className="scan-timeline__time">{formatTime(scan.created_at)}</div>
        </div>
      </div>
      <div className="scan-timeline__arrow">→</div>
      <div className="scan-timeline__item">
        <span className="scan-timeline__icon">✅</span>
        <div>
          <div className="scan-timeline__label">Completed</div>
          <div className="scan-timeline__date">{formatDateShort(done)}</div>
          <div className="scan-timeline__time">{formatTime(done)}</div>
        </div>
      </div>
      <div className="scan-timeline__arrow">→</div>
      <div className="scan-timeline__item scan-timeline__item--duration">
        <span className="scan-timeline__icon">⏱️</span>
        <div>
          <div className="scan-timeline__label">Duration</div>
          <div className="scan-timeline__duration">{formatDuration(scan.created_at, done)}</div>
        </div>
      </div>
    </div>
  );
}

// ── Scan Modal ────────────────────────────────────────────────────────────────
function ScanModal({ scan, onClose, riskColor, onExport, exporting }) {
  const [vulnFilter,   setVulnFilter]   = useState("ALL");
  const [vulnSearch,   setVulnSearch]   = useState("");
  const [expanded,     setExpanded]     = useState(new Set());
  const [fixVuln,      setFixVuln]      = useState(null);
  const [apkViewVuln,  setApkViewVuln]  = useState(null);

  useEffect(() => {
    document.body.style.overflow = "hidden";
    const handleKey = (e) => {
      if (e.key === "Escape") {
        if (apkViewVuln) { setApkViewVuln(null); return; }
        if (fixVuln)     { setFixVuln(null);     return; }
        onClose();
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => { document.body.style.overflow = ""; window.removeEventListener("keydown", handleKey); };
  }, [onClose, fixVuln, apkViewVuln]);

  const results   = scan.results ?? {};
  const vulns     = results.vulnerabilities ?? [];
  const summary   = results.summary ?? {};
  const perms     = results.permissions ?? [];
  const sevCounts = summary.severity_counts ?? {};
  const repoUrl   = scan.github_repo_url || results.github_repo_url || null;
  const branch    = scan.github_branch   || results.github_branch   || "main";
  const fileInfo  = results.file_info ?? {};

  const filteredVulns = vulns.filter(v => {
    const matchSev  = vulnFilter === "ALL" || v.severity === vulnFilter;
    const matchText = !vulnSearch || (v.title ?? v.name ?? "").toLowerCase().includes(vulnSearch.toLowerCase());
    return matchSev && matchText;
  });

  const toggleExpand = (i) => {
    setExpanded(prev => {
      const next = new Set(prev);
      next.has(i) ? next.delete(i) : next.add(i);
      return next;
    });
  };

  const isRepo = scan.scan_type === "repo";
  const isIpa  = (scan.filename || "").toLowerCase().endsWith(".ipa");

  if (scan.status === "failed") {
    return (
      <div className="scan-modal-backdrop" onClick={onClose}>
        <div className="scan-modal" onClick={e => e.stopPropagation()}>
          <div className="scan-modal__failed">
            <div>
              <div style={{ fontSize:18, fontWeight:700, marginBottom:8 }}>❌ Scan Failed</div>
              <div style={{ fontSize:14, color:"#a0aaba", marginBottom:16 }}>This scan failed to complete. Please try scanning again.</div>
              <TimelineRow scan={scan} />
            </div>
            <button className="scan-modal__close" onClick={onClose}>✕</button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <>
      {/* APK Source Modal — highest zIndex */}
      {apkViewVuln && (
        <ApkSourceModal vuln={apkViewVuln} onClose={() => setApkViewVuln(null)} />
      )}
      {/* How to Fix Modal */}
      {fixVuln && (
        <HowToFixModal vuln={fixVuln} onClose={() => setFixVuln(null)} />
      )}

      <div className="scan-modal-backdrop" onClick={onClose}>
        <div className="scan-modal" onClick={e => e.stopPropagation()}>

          {/* Header */}
          <div className="scan-modal__header">
            <div className="scan-modal__header-left">
              <div>
                <div className="scan-modal__filename">{scan.filename || scan.app_name}</div>
                <div className="scan-modal__meta-row">
                  <span className="scan-modal__id">Scan #{scan.id}</span>
                  {scan.file_size > 0 && <span className="scan-modal__size">· {formatSize(scan.file_size)}</span>}
                  <span className={`scan-modal__type-badge ${isRepo ? "repo" : "apk"}`}>
                    {isRepo ? "REPO SCAN" : isIpa ? "IPA" : "APK"}
                  </span>
                </div>
              </div>
            </div>
            <div className="scan-modal__header-right">
              <button className={`export-pdf-btn ${exporting ? "exporting" : ""}`} onClick={onExport} disabled={exporting}>
                {exporting ? <><span className="export-spinner" /> Generating PDF…</> : <>📄 Export PDF Report</>}
              </button>
              <button className="scan-modal__close" onClick={onClose} title="Close (Esc)">✕</button>
            </div>
          </div>

          {/* Body */}
          <div className="scan-modal__body">
            <TimelineRow scan={scan} />
            {isRepo && <RepoScanBanner />}

            {/* Stat Cards */}
            <div className="detail-stat-grid">
              {[
                { label:"Risk Score",  value: scan.risk_score ?? "—",          color: riskColor(scan.risk_level), text: false },
                { label:"Risk Level",  value: scan.risk_level ?? "—",          color: riskColor(scan.risk_level), text: true  },
                { label:"Total Vulns", value: scan.total_vulnerabilities ?? 0, color: "#F1FAEE",                  text: false },
                { label:"Critical",    value: sevCounts.CRITICAL ?? 0,         color: "#ff6b6b",                  text: false },
                { label:"High",        value: sevCounts.HIGH ?? 0,             color: "#f97316",                  text: false },
                { label:"Medium",      value: sevCounts.MEDIUM ?? 0,           color: "#eab308",                  text: false },
                { label:"Low",         value: sevCounts.LOW ?? 0,              color: "#10b981",                  text: false },
              ].map(item => (
                <div key={item.label} className={`detail-stat-card${item.text ? " detail-stat-card--wide" : ""}`}>
                  <div className={item.text ? "detail-stat-card__value detail-stat-card__value--text" : "detail-stat-card__value"} style={{ color: item.color }}>
                    {item.value}
                  </div>
                  <div className="detail-stat-card__label">{item.label}</div>
                </div>
              ))}
            </div>

            {/* Donut + meta */}
            <div className="modal-info-row">
              {scan.total_vulnerabilities > 0 && (
                <SeverityDonut sevCounts={sevCounts} total={scan.total_vulnerabilities} />
              )}
              <div className="modal-info-right">
               
                {summary.owasp_categories?.length > 0 && (
                  <div className="owasp-tags">
                    <span className="owasp-tags__label">OWASP Categories</span>
                    <div className="owasp-tags__list">
                      {summary.owasp_categories.map(cat => (
                        <span key={cat} className="owasp-tag">
                          {resolveOwaspLabel(cat)}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Vulnerabilities */}
            <div className="detail-section">
              <div className="detail-section__title">
                Vulnerabilities
                <span className="detail-section__count">{filteredVulns.length} / {vulns.length}</span>
              </div>
              {vulns.length > 0 && (
                <div className="vuln-filters">
                  <input
                    className="vuln-search"
                    placeholder="🔍 Search vulnerabilities…"
                    value={vulnSearch}
                    onChange={e => setVulnSearch(e.target.value)}
                  />
                  <div className="vuln-filter-pills">
                    {["ALL","CRITICAL","HIGH","MEDIUM","LOW"].map(f => (
                      <button
                        key={f}
                        className={`vuln-filter-pill vuln-filter-pill--${f.toLowerCase()} ${vulnFilter === f ? "active" : ""}`}
                        onClick={() => setVulnFilter(f)}
                      >
                        {f === "ALL" ? `All (${vulns.length})` : `${f} (${sevCounts[f] ?? 0})`}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {filteredVulns.length === 0 ? (
                <div className="detail-empty-state">
                  {vulns.length === 0 ? "✅ No vulnerabilities detected." : "No vulnerabilities match your filter."}
                </div>
              ) : (
                <div className="detail-vuln-list">
                  {filteredVulns.map((v, i) => {
                    const rawGhUrl = (v.github_url && v.github_url !== "null" && v.github_url !== "undefined")
                      ? v.github_url : null;

                    const filePath = v.file_path || v.file || "";

                    // APK-only: explicitly tagged, JADX path, DEX, or no source + no GitHub URL
                    const isApkFinding =
                      v.finding_source === "apk"
                      || isJadxPath(filePath)
                      || /^classes\d*\.dex/i.test(filePath)

                  const resolvedLine = (() => {
  if (/androidmanifest/i.test(filePath)) return null;
  if (v.line_number) return v.line_number;
  const rows = normalizeSnippet(v.code_snippet);
  return rows.find(r => r.is_vulnerable)?.line ?? null;
})();

const ghUrl = isApkFinding
  ? null
  : (() => {
      if (rawGhUrl && !isThirdPartyPath(rawGhUrl)) {
        return resolvedLine ? `${rawGhUrl}#L${resolvedLine}` : rawGhUrl;
      }
      return buildGithubUrl(repoUrl, branch, filePath, resolvedLine);
    })();

                    return (
                      <div key={i} className={`vuln-card ${expanded.has(i) ? "expanded" : ""}`}
                        style={{ borderLeftColor: riskColor(v.severity) }}>

                        {/* Card header */}
                        <div className="vuln-card__header" onClick={() => toggleExpand(i)}>
                          <span className={`risk-badge risk-badge--${(v.severity||"low").toLowerCase()}`}>{v.severity}</span>
                          <span className="vuln-card__title">{v.title ?? v.name}</span>
                          {v.owasp      && <span className="vuln-card__owasp">{v.owasp}</span>}
                          {v.cwe_id     && <span className="vuln-card__cwe">{v.cwe_id}</span>}
                          {v.cvss_score && <span className="vuln-card__cvss">CVSS {v.cvss_score}</span>}

                          {/* How to Fix button */}
                          <button
                            onClick={e => { e.stopPropagation(); setFixVuln(v); }}
                            style={{
                              display:"inline-flex", alignItems:"center", gap:4,
                              background:"linear-gradient(135deg,rgba(99,102,241,0.15),rgba(139,92,246,0.15))",
                              color:"#a78bfa",
                              border:"1px solid rgba(139,92,246,0.35)",
                              borderRadius:5, padding:"3px 9px",
                              fontSize:11, fontWeight:600, cursor:"pointer",
                              whiteSpace:"nowrap", flexShrink:0, transition:"all 0.15s",
                            }}
                            onMouseEnter={e => { e.currentTarget.style.background="linear-gradient(135deg,rgba(99,102,241,0.28),rgba(139,92,246,0.28))"; e.currentTarget.style.borderColor="rgba(139,92,246,0.6)"; }}
                            onMouseLeave={e => { e.currentTarget.style.background="linear-gradient(135deg,rgba(99,102,241,0.15),rgba(139,92,246,0.15))"; e.currentTarget.style.borderColor="rgba(139,92,246,0.35)"; }}
                          >
                            🔧 How to Fix
                          </button>

                          {/* GitHub button OR clickable APK badge */}
                          {ghUrl ? (
                            <GitHubBtn url={ghUrl} />
                          ) : (
                            <ApkOnlyBadge onClick={() => setApkViewVuln(v)} />
                          )}

                          <span className="vuln-card__toggle">{expanded.has(i) ? "▲" : "▼"}</span>
                        </div>

                        {/* Expanded body */}
                        {expanded.has(i) && (
                          <div className="vuln-card__body">
                            {v.description    && <div className="vuln-card__desc">{v.description}</div>}
                            {v.recommendation && <div className="vuln-card__rec">💡 {v.recommendation}</div>}
                            {v.files?.length > 0 && (
                              <div style={{ marginTop:10 }}>
                                <div style={{ fontSize:11, color:"#475569", fontWeight:600, marginBottom:6, textTransform:"uppercase", letterSpacing:"0.05em" }}>
                                  📄 Found in {v.files.length} file{v.files.length !== 1 ? "s" : ""}
                                </div>
                                <div style={{ display:"flex", flexDirection:"column", gap:4 }}>
                                  {v.files.slice(0,5).map((f, fi) => {
                                    const parts    = f.split("/");
                                    const filename = parts[parts.length - 1];
                                    const dir      = parts.slice(0, -1).join("/");
                                    return (
                                      <div key={fi} style={{ display:"flex", alignItems:"center", gap:8, background:"rgba(255,255,255,0.03)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:6, padding:"5px 10px", fontFamily:"'JetBrains Mono','Fira Code',monospace" }}>
                                        <span style={{ fontSize:11, color:"#475569" }}>{dir ? dir + "/" : ""}</span>
                                        <span style={{ fontSize:11, color:"#93c5fd", fontWeight:600 }}>{filename}</span>
                                      </div>
                                    );
                                  })}
                                  {v.files.length > 5 && <div style={{ fontSize:11, color:"#475569", padding:"3px 10px" }}>+{v.files.length - 5} more files</div>}
                                </div>
                              </div>
                            )}
                            {(v.code_snippet || v.file_path) && (
                              <CodeSnippet
                                filePath={v.file_path || v.file}
                                lineNumber={v.line_number}
                                codeSnippet={v.code_snippet}
                                vulnName={v.name || v.title}
                                githubUrl={ghUrl}
                              />
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Permissions */}
            {perms.length > 0 && (
              <div className="detail-section">
                <div className="detail-section__title">Permissions <span className="detail-section__count">{perms.length}</span></div>
                <div className="detail-perms-grid">
                  {perms.map((p, i) => (
                    <span key={i} className={`perm-tag ${p.dangerous ? "perm-tag--dangerous" : "perm-tag--normal"}`}>
                      {p.dangerous ? "⚠️ " : "✓ "}{p.name?.split(".").pop() ?? p.name}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
}

// ── Score Info ────────────────────────────────────────────────────────────────
function ScoreInfo() {
  const [visible, setVisible] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    if (!visible) return;
    const handler = (e) => { if (ref.current && !ref.current.contains(e.target)) setVisible(false); };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [visible]);

  const bands = [
    { range: "75 – 100", level: "LOW",      color: "#10b981" },
    { range: "50 – 74",  level: "MEDIUM",   color: "#eab308" },
    { range: "25 – 49",  level: "HIGH",     color: "#f97316" },
    { range: "0 – 24",   level: "CRITICAL", color: "#ff6b6b" },
  ];

  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button
        onClick={() => setVisible(v => !v)}
        style={{ display:"inline-flex", alignItems:"center", justifyContent:"center", width:32, height:32, borderRadius:"50%", background:visible?"rgba(99,102,241,0.18)":"rgba(255,255,255,0.06)", border:`1px solid ${visible?"rgba(99,102,241,0.45)":"rgba(255,255,255,0.10)"}`, color:visible?"#a78bfa":"#64748b", fontSize:15, cursor:"pointer", transition:"all 0.15s" }}
        title="Risk Score Guide"
      >ⓘ</button>

      {visible && (
        <div onClick={e => e.stopPropagation()} style={{ position:"absolute", top:"calc(100% + 10px)", right:0, zIndex:9999, background:"#1a2030", border:"1px solid rgba(255,255,255,0.12)", borderRadius:12, padding:"16px 18px", width:272, boxShadow:"0 16px 48px rgba(0,0,0,0.65)", fontWeight:400 }}>
          <div style={{ position:"absolute", top:-6, right:10, width:10, height:10, background:"#1a2030", border:"1px solid rgba(255,255,255,0.12)", borderBottom:"none", borderRight:"none", transform:"rotate(45deg)" }} />
          <div style={{ fontSize:12, fontWeight:700, color:"#e2e8f0", marginBottom:4 }}>📊 Risk Score Guide</div>
          <div style={{ fontSize:11, color:"#64748b", lineHeight:1.6, marginBottom:12 }}>
            Starts at <strong style={{ color:"#cbd5e1" }}>100</strong> — points deducted per vulnerability:
          </div>
          <div style={{ display:"flex", flexDirection:"column", gap:4, marginBottom:12 }}>
            {[
              { sev:"CRITICAL", penalty:25, color:"#ff6b6b" },
              { sev:"HIGH",     penalty:10, color:"#f97316" },
              { sev:"MEDIUM",   penalty:4,  color:"#eab308" },
              { sev:"LOW",      penalty:1,  color:"#10b981" },
            ].map(({ sev, penalty, color }) => (
              <div key={sev} style={{ display:"flex", alignItems:"center", justifyContent:"space-between", background:"rgba(255,255,255,0.04)", borderRadius:6, padding:"5px 10px" }}>
                <span style={{ fontSize:10, fontWeight:700, color, background:color+"1a", border:`1px solid ${color}44`, borderRadius:4, padding:"1px 8px" }}>{sev}</span>
                <span style={{ fontSize:11, color:"#94a3b8" }}>−<strong style={{ color:"#e2e8f0" }}>{penalty}</strong> pts each</span>
              </div>
            ))}
          </div>
          <div style={{ borderTop:"1px solid rgba(255,255,255,0.07)", paddingTop:10 }}>
            <div style={{ fontSize:10, fontWeight:700, color:"#475569", textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:7 }}>Score → Risk Level</div>
            <div style={{ display:"flex", flexDirection:"column", gap:4 }}>
              {bands.map(({ range, level, color }) => (
                <div key={level} style={{ display:"flex", alignItems:"center", justifyContent:"space-between" }}>
                  <span style={{ fontSize:10, fontWeight:700, color, background:color+"1a", border:`1px solid ${color}44`, borderRadius:4, padding:"1px 8px" }}>{level}</span>
                  <span style={{ fontSize:11, color:"#94a3b8", fontFamily:"monospace" }}>{range}</span>
                </div>
              ))}
            </div>
          </div>
          <div style={{ marginTop:10, fontSize:10, color:"#475569", borderTop:"1px solid rgba(255,255,255,0.06)", paddingTop:8 }}>
            Score is clamped between <strong style={{ color:"#cbd5e1" }}>0</strong> and <strong style={{ color:"#cbd5e1" }}>100</strong>.
          </div>
        </div>
      )}
    </div>
  );
}

// ── Main ──────────────────────────────────────────────────────────────────────
export default function ScanHistory({ openScanId: openScanIdProp }) {
  const location = useLocation();
  const navigate = useNavigate();

  const initialScanId = useRef(location.state?.openScanId ?? null);

  useEffect(() => {
    if (location.state?.openScanId) {
      navigate(location.pathname, { replace: true, state: {} });
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const [scans, setScans] = useState([]);

  useEffect(() => {
    return () => { setModalScan(null); };
  }, []);

  const [loading, setLoading]             = useState(true);
  const [hasProcessing, setHasProcessing] = useState(false);
  const [modalScan, setModalScan]         = useState(null);

  useEffect(() => {
    return () => setModalScan(null);
  }, []);

  const [search, setSearch]               = useState("");
  const [riskFilter, setRiskFilter]       = useState("ALL");
  const [sortBy, setSortBy]               = useState("date_desc");
  const [exporting, setExporting]         = useState(null);
  const [deleteConfirm, setDeleteConfirm] = useState(null);

  const prevAllRef  = useRef(null);
  const isFirstPoll = useRef(true);

  const fetchHistory = useCallback(async () => {
    try {
      const res  = await api.get("/scan/history");
      const all  = res?.data?.data ?? res?.data ?? [];
      const done = all
        .filter(s => DONE_STATUSES.has((s.status || "").toLowerCase()))
        .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
      const proc = all.filter(s => !DONE_STATUSES.has((s.status || "").toLowerCase()));
      setScans(done);
      setHasProcessing(proc.length > 0);
      setLoading(false);

      if (isFirstPoll.current && done.length > 0) {
        const latest = done[0];
        const alreadyOpened = sessionStorage.getItem(`scan_opened_${latest.id}`);
        if (!alreadyOpened && openScanIdProp) {
          sessionStorage.setItem(`scan_opened_${latest.id}`, '1');
          setModalScan(latest);
        }
      }

      if (!isFirstPoll.current && prevAllRef.current) {
        const prevMap = new Map(prevAllRef.current.map(s => [s.id, s]));
        done.forEach(scan => {
          const prev = prevMap.get(scan.id);
          if (prev && !DONE_STATUSES.has((prev.status || "").toLowerCase())) {
            const failed = (scan.status || "").toLowerCase() === "failed";
            pushNotif({ type: failed ? N_TYPE.FAILED : N_TYPE.COMPLETED, title: scan.filename || scan.app_name || "Unknown", detail: failed ? "Scan failed to complete." : "", riskLevel: failed ? null : (scan.risk_level || null), vulnCount: failed ? null : (scan.total_vulnerabilities ?? scan.vulnerabilities_count ?? null), startTime: scan.created_at, endTime: scan.updated_at || scan.completed_at || new Date().toISOString() });
            if (!failed) {
              const alreadyOpened = sessionStorage.getItem(`scan_opened_${scan.id}`);
              if (!alreadyOpened) {
                sessionStorage.setItem(`scan_opened_${scan.id}`, '1');
                setModalScan(scan);
              }
            }
          }
          if (!prev) {
            const failed = (scan.status || "").toLowerCase() === "failed";
            pushNotif({ type: failed ? N_TYPE.FAILED : N_TYPE.COMPLETED, title: scan.filename || scan.app_name || "Unknown", riskLevel: failed ? null : (scan.risk_level || null), vulnCount: failed ? null : (scan.total_vulnerabilities ?? scan.vulnerabilities_count ?? null), startTime: scan.created_at, endTime: scan.updated_at || scan.completed_at || new Date().toISOString() });
          }
        });
        proc.forEach(scan => {
          if (!prevMap.has(scan.id)) {
            pushNotif({ type: N_TYPE.STARTED, title: scan.filename || scan.app_name || "Unknown", detail: "Scan started — analyzing for vulnerabilities…", startTime: scan.created_at });
          }
        });
      }
      prevAllRef.current  = all;
      isFirstPoll.current = false;

    } catch (err) {
      console.error("History fetch error:", err);
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchHistory();
    pollRef.current = setInterval(fetchHistory, POLL_INTERVAL);
    return () => clearInterval(pollRef.current);
  }, [fetchHistory]);

  const pollRef = useRef(null);

  const handleExport = async (scan) => {
    setExporting(scan.id);
    try { await exportToPDF(scan); }
    catch (e) { alert("PDF export failed."); }
    finally { setExporting(null); }
  };

  const handleDelete = async (scan) => {
    const name      = scan.filename || scan.app_name || "Unknown";
    const deletedBy = getCurrentUserName();
    try {
      await api.delete(`/scan/${scan.id}`);
      setScans(prev => prev.filter(s => s.id !== scan.id));
      if (modalScan?.id === scan.id) setModalScan(null);
      pushNotif({ type: N_TYPE.DELETED, title: name, detail: `Deleted by ${deletedBy} · Risk: ${scan.risk_level || "—"} · ${scan.total_vulnerabilities ?? 0} vulns`, riskLevel: scan.risk_level || null, vulnCount: scan.total_vulnerabilities ?? scan.vulnerabilities_count ?? null, startTime: scan.created_at, endTime: scan.updated_at || scan.completed_at || null });
    } catch {
      alert("Delete failed.");
    } finally {
      setDeleteConfirm(null);
    }
  };

  const riskColor      = (level) => ({ CRITICAL:"#ff6b6b", HIGH:"#f97316", MEDIUM:"#eab308", LOW:"#10b981" }[level] ?? "#8D99AE");
  const riskBadgeClass = (level) => ({ CRITICAL:"risk-badge--critical", HIGH:"risk-badge--high", MEDIUM:"risk-badge--medium", LOW:"risk-badge--low" }[level] ?? "risk-badge--low");
  const riskOrder      = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3 };

  const filtered = scans
    .filter(s => {
      const matchSearch = (s.filename || s.app_name || "").toLowerCase().includes(search.toLowerCase());
      const matchRisk   = riskFilter === "ALL" || s.risk_level === riskFilter;
      return matchSearch && matchRisk;
    })
    .sort((a, b) => {
      switch (sortBy) {
        case "date_desc": return new Date(b.created_at) - new Date(a.created_at);
        case "date_asc":  return new Date(a.created_at) - new Date(b.created_at);
        case "risk":      return (riskOrder[a.risk_level] ?? 3) - (riskOrder[b.risk_level] ?? 3);
        case "vulns":     return (b.total_vulnerabilities ?? 0) - (a.total_vulnerabilities ?? 0);
        case "score":     return (a.risk_score ?? 0) - (b.risk_score ?? 0);
        default: return 0;
      }
    });

  if (loading) {
    return (
      <div className="db-main">
        <div className="db-header">
          <div className="db-header__title">Scan History</div>
          <div className="db-header__sub">Loading your scans…</div>
        </div>
        <div className="sh-skeleton-list">
          {[...Array(4)].map((_,i) => <div key={i} className="sh-skeleton-row" style={{ animationDelay:`${i*0.1}s` }} />)}
        </div>
      </div>
    );
  }

  return (
    <div className="db-main">

      {modalScan && (
        <ScanModal scan={modalScan} onClose={() => setModalScan(null)} riskColor={riskColor}
          onExport={() => handleExport(modalScan)} exporting={exporting === modalScan.id} />
      )}

      {deleteConfirm && (
        <div className="scan-modal-backdrop" onClick={() => setDeleteConfirm(null)}>
          <div className="delete-confirm-dialog" onClick={e => e.stopPropagation()}>
            <div className="delete-confirm__icon">🗑️</div>
            <div className="delete-confirm__title">Delete Scan?</div>
            <div className="delete-confirm__sub">
              Permanently delete <strong>{deleteConfirm.filename || deleteConfirm.app_name}</strong> and all its results?
            </div>
            <div className="delete-confirm__actions">
              <button className="delete-confirm__cancel" onClick={() => setDeleteConfirm(null)}>Cancel</button>
              <button className="delete-confirm__ok" onClick={() => handleDelete(deleteConfirm)}>Delete</button>
            </div>
          </div>
        </div>
      )}

      <div className="db-header">
        <div>
          <div className="db-header__title">Scan History</div>
          <div className="db-header__sub">
            Your completed vulnerability scans
            {hasProcessing && (
              <span className="processing-banner__note" style={{ marginLeft:10 }}>
                <span className="processing-pulse">● </span>
                Scans in progress — results will appear here when complete
              </span>
            )}
          </div>
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:12 }}>
          <NotificationBell />
          <ScoreInfo />
          <span className="sh-count">{filtered.length} RESULT{filtered.length !== 1 ? "S" : ""}</span>
        </div>
      </div>

      <div className="db-card">
        <div className="sh-filters">
          <div className="sh-field">
            <label>Search</label>
            <input className="sh-input" placeholder="Search by filename…" value={search} onChange={e => setSearch(e.target.value)} />
          </div>
          <div className="sh-field">
            <label>Risk Level</label>
            <select className="sh-select" value={riskFilter} onChange={e => setRiskFilter(e.target.value)}>
              <option value="ALL">All Levels</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
          <div className="sh-field">
            <label>Sort By</label>
            <select className="sh-select" value={sortBy} onChange={e => setSortBy(e.target.value)}>
              <option value="date_desc">Newest First</option>
              <option value="date_asc">Oldest First</option>
              <option value="risk">Risk Level</option>
              <option value="vulns">Most Vulnerabilities</option>
              <option value="score">Lowest Score</option>
            </select>
          </div>
        </div>
      </div>

      <div className="db-card">
        <div className="db-card__header">
          <span className="db-card__title">Completed Scans</span>
          <span className="sh-count">{filtered.length} ENTRIES</span>
        </div>
        <div className="db-table-wrap db-table-wrap--scrollable">
          <table className="db-table">
            <thead>
              <tr>
                <th>APPLICATION</th>
                <th>STARTED</th>
                <th>COMPLETED</th>
                <th>DURATION</th>
                <th>SIZE</th>
                <th>RISK</th>
                <th>SCORE</th>
                <th>VULNS</th>
                <th>STATUS</th>
                <th className="sh-th-actions">ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr><td colSpan={10} className="db-table__empty">
                  {scans.length === 0
                    ? hasProcessing ? "⏳ Your scan is in progress — it will appear here when complete."
                                    : "🛡️ No scans yet. Upload an APK or IPA to get started."
                    : "No results match your filters."}
                </td></tr>
              ) : (
                filtered.map(scan => {
                  const done   = completedAt(scan);
                  const isRepo = scan.scan_type === "repo";
                  return (
                    <tr key={scan.id} className="db-table__row" onClick={() => setModalScan(scan)} style={{ cursor:"pointer" }}>
                      <td>
                        <div className="db-app-name">
                          <div className="sh-app">
                            <span className="sh-app__name">{scan.filename || scan.app_name}</span>
                            <span className="sh-app__meta">#{scan.id}</span>
                          </div>
                        </div>
                      </td>
                      <td>
                        <div className="time-cell">
                          <div className="time-cell__date">{formatDateShort(scan.created_at)}</div>
                          <div className="time-cell__time">{formatTime(scan.created_at)}</div>
                        </div>
                      </td>
                      <td>
                        <div className="time-cell">
                          <div className="time-cell__date">{formatDateShort(done)}</div>
                          <div className="time-cell__time">{formatTime(done)}</div>
                        </div>
                      </td>
                      <td><span className="duration-badge">{formatDuration(scan.created_at, done)}</span></td>
                      <td className="db-table__muted">{formatSize(scan.file_size)}</td>
                      <td><span className={`risk-badge ${riskBadgeClass(scan.risk_level)}`}>{scan.risk_level ?? "LOW"}</span></td>
                      <td className="db-table__center">{scan.risk_score ?? "—"}</td>
                      <td className="db-table__center">{scan.total_vulnerabilities ?? 0}</td>
                      <td><span className={`db-status db-status--${(scan.status||"unknown").toLowerCase()}`}>{scan.status}</span></td>
                      <td className="sh-actions-cell" onClick={e => e.stopPropagation()}>
                        <button className="sh-btn sh-btn--view" onClick={() => setModalScan(scan)}>🔍 View</button>
                        <button className="sh-btn sh-btn--export" onClick={() => handleExport(scan)} disabled={exporting === scan.id} title="Export PDF">
                          {exporting === scan.id ? <span className="export-spinner" style={{width:12,height:12}} /> : "📄"}
                        </button>
                        <button className="sh-btn sh-btn--delete" onClick={() => setDeleteConfirm(scan)} title="Delete">🗑️</button>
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