import React, { useEffect, useState, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { getScanDetail } from "../api/api";
import "../styles/Results.css";

const SEV_COLOR = {
  CRITICAL: "#E63946",
  HIGH:     "#f97316",
  MEDIUM:   "#eab308",
  LOW:      "#10b981",
  INFO:     "#38bdf8",
};

const SEV_ICON = {
  CRITICAL: "☠",
  HIGH:     "⚠",
  MEDIUM:   "◆",
  LOW:      "●",
  INFO:     "ℹ",
};

// ── GitHub helpers ─────────────────────────────────────────────────────────────
const THIRD_PARTY_SEGMENTS = [
  "com/google/","com/android/","androidx/","android/support/","kotlin/","kotlinx/",
  "okhttp3/","retrofit2/","com/squareup/","com/facebook/","io/reactivex/","org/apache/",
  "org/jetbrains/","com/jakewharton/","com/bumptech/","io/grpc/","com/crashlytics/",
  "io/fabric/","com/datadog/","dagger/","javax/","java/lang/","java/util/",
];

const BINARY_EXTENSIONS = [
  ".dex",".so",".jar",".aar",".apk",".class",".bin",".zip",
  ".png",".jpg",".jpeg",".webp",".ttf",".otf",".mp3",".mp4",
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

  if (/^jadx\/sources\//.test(path)) {
    path = "app/src/main/java/" + path.replace(/^jadx\/sources\//, "");
  } else if (/^jadx\/resources\//.test(path)) {
    path = "app/src/main/res/" + path.replace(/^jadx\/resources\//, "");
  } else if (/^jadx\//.test(path)) {
    const inner = path.replace(/^jadx\//, "");
    if (/androidmanifest/i.test(inner) || /^res\//i.test(inner)) {
      path = "app/src/main/" + inner;
    } else {
      path = "app/src/main/java/" + inner;
    }
  } else if (/^androidmanifest\.xml$/i.test(path)) {
    path = "app/src/main/AndroidManifest.xml";
  } else if (/network.?security.?config/i.test(path) && /\.xml$/.test(path)) {
    path = "app/src/main/res/xml/network_security_config.xml";
  }

  return path;
}

function buildGithubUrl(repoUrl, branch, filePath, lineNumber) {
  if (!repoUrl || !filePath) return null;
  if (isThirdPartyPath(filePath)) return null;
  // JADX/DEX = decompiled APK — line numbers won't match original source
  if (isJadxPath(filePath)) return null;
  const ghPath = convertToGithubPath(filePath);
  if (!ghPath) return null;
  // Only append line anchor if we're confident it's a direct repo source file
  // (not a generated/merged file like merged AndroidManifest)
  const isGeneratedFile = /^app\/src\/main\/AndroidManifest\.xml$/i.test(ghPath)
    && !/^androidmanifest\.xml$/i.test(filePath.replace(/^repo\//, ""));
  const line = (lineNumber && !isGeneratedFile) ? `#L${lineNumber}` : "";
  return `${repoUrl}/blob/${branch || "main"}/${ghPath}${line}`;
}

// ── APK Decompiled Source Modal ───────────────────────────────────────────────
function ApkSourceModal({ vuln, onClose }) {
  const filePath    = vuln.file_path || vuln.file || "";
  const displayPath = filePath
    .replace(/^repo\//, "")
    .replace(/^jadx\/sources\//, "")
    .replace(/^jadx\/resources\//, "")
    .replace(/^jadx\//, "");
  const sev      = vuln.severity || "LOW";
  const sevColor = SEV_COLOR[sev] || "#E63946";

  const rows     = normalizeSnippet(vuln.code_snippet);
  const keywords = getVulnKeywords(vuln.name || vuln.title);
  const resolvedLine = vuln.line_number
    ?? rows.find(r => r.is_vulnerable)?.line
    ?? null;

  return (
    <div
      onClick={onClose}
      style={{
        position:"fixed", inset:0,
        background:"rgba(0,0,0,0.80)",
        backdropFilter:"blur(4px)",
        zIndex:1100,
        display:"flex", alignItems:"center", justifyContent:"center",
        padding:20,
      }}
    >
      <div
        onClick={e => e.stopPropagation()}
        style={{
          background:"#13191f",
          border:"1px solid rgba(255,255,255,0.10)",
          borderTop:`3px solid #f97316`,
          borderRadius:14,
          width:"100%", maxWidth:780,
          maxHeight:"88vh",
          display:"flex", flexDirection:"column",
          overflow:"hidden",
          boxShadow:"0 25px 60px rgba(0,0,0,0.7)",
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
                fontSize:11, fontWeight:700,
                color:"#f97316",
                background:"rgba(249,115,22,0.12)",
                border:"1px solid rgba(249,115,22,0.35)",
                borderRadius:5, padding:"2px 9px",
              }}>
                📦 APK Scan — Decompiled Source
              </span>
              <span style={{
                fontSize:11, fontWeight:700,
                color:sevColor,
                background:sevColor+"22",
                border:`1px solid ${sevColor}44`,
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
              extracted from the compiled APK binary using JADX. This means:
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
                {/* File path bar */}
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
                {/* Code rows */}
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
                          {parts.map((p, i) =>
                            p.highlight ? (
                              <mark key={i} style={{
                                background:"#E63946", color:"#fff",
                                borderRadius:3, padding:"0 3px",
                                fontWeight:800, boxShadow:"0 0 6px rgba(230,57,70,0.6)",
                              }}>{p.text}</mark>
                            ) : (
                              <span key={i}>{p.text}</span>
                            )
                          )}
                        </span>
                        {row.is_vulnerable && resolvedLine && (
                          <span style={{
                            marginLeft:12, fontSize:10, color:"#fff",
                            background:"#E63946", borderRadius:4,
                            padding:"1px 8px", whiteSpace:"nowrap",
                            alignSelf:"center", fontWeight:800,
                            boxShadow:"0 0 6px rgba(230,57,70,0.4)",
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

// ── AI How to Fix Modal ────────────────────────────────────────────────────────
function HowToFixModal({ vuln, onClose }) {
  const [loading, setLoading]   = useState(true);
  const [fixText, setFixText]   = useState("");
  const [error, setError]       = useState(null);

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
          <div key={idx} style={{
            background: "#0d1117", border: "1px solid rgba(255,255,255,0.10)",
            borderRadius: 8, overflow: "hidden", marginTop: 10,
          }}>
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
        <div key={idx} style={{ marginTop: 8 }}>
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
          title:        vuln.title || vuln.name || "Unknown Vulnerability",
          severity:     vuln.severity || "UNKNOWN",
          description:  vuln.description  || "",
          owasp:        vuln.owasp         || "",
          cwe_id:       vuln.cwe_id        || "",
          file_path:    vuln.file_path     || vuln.file || "",
          line_number:  vuln.line_number   || "",
          code_snippet: vuln.code_snippet  || "",
        };
        const token = localStorage.getItem("mobile_token") || "";
        const res = await fetch("/api/fix-suggestion", {
          method: "POST",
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

  const sev = vuln.severity || "LOW";
  const sections = fixText ? parseSections(fixText) : [];

  return (
    <div onClick={onClose} style={{ position:"fixed", inset:0, background:"rgba(0,0,0,0.75)", backdropFilter:"blur(4px)", zIndex:1000, display:"flex", alignItems:"center", justifyContent:"center", padding:"20px" }}>
      <div onClick={e => e.stopPropagation()} style={{ background:"#13191f", border:"1px solid rgba(255,255,255,0.10)", borderTop:`3px solid ${SEV_COLOR[sev] || "#E63946"}`, borderRadius:14, width:"100%", maxWidth:720, maxHeight:"88vh", display:"flex", flexDirection:"column", overflow:"hidden", boxShadow:"0 25px 60px rgba(0,0,0,0.6)" }}>

        {/* Modal Header */}
        <div style={{ padding:"18px 22px", borderBottom:"1px solid rgba(255,255,255,0.07)", display:"flex", alignItems:"flex-start", gap:12, flexShrink:0 }}>
          <div style={{ width:36, height:36, borderRadius:8, background:SEV_COLOR[sev]+"22", border:`1px solid ${SEV_COLOR[sev]}44`, display:"flex", alignItems:"center", justifyContent:"center", fontSize:18, flexShrink:0 }}>
            🔧
          </div>
          <div style={{ flex:1, minWidth:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:8, flexWrap:"wrap", marginBottom:4 }}>
              <span style={{ fontSize:11, fontWeight:700, color:SEV_COLOR[sev], background:SEV_COLOR[sev]+"22", border:`1px solid ${SEV_COLOR[sev]}44`, borderRadius:4, padding:"2px 8px" }}>
                {SEV_ICON[sev]} {sev}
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
          <button onClick={onClose} style={{ background:"rgba(255,255,255,0.07)", border:"1px solid rgba(255,255,255,0.10)", borderRadius:6, color:"#94a3b8", fontSize:16, width:32, height:32, cursor:"pointer", display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0, transition:"background 0.15s" }}
            onMouseEnter={e => e.currentTarget.style.background="rgba(255,255,255,0.12)"}
            onMouseLeave={e => e.currentTarget.style.background="rgba(255,255,255,0.07)"}
          >✕</button>
        </div>

        {/* Modal Body */}
        <div style={{ overflowY:"auto", padding:"20px 22px", flex:1 }}>
          {loading && (
            <div style={{ display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", gap:16, padding:"48px 0" }}>
              <div style={{ width:48, height:48, borderRadius:"50%", border:"3px solid rgba(255,255,255,0.06)", borderTop:`3px solid ${SEV_COLOR[sev]}`, animation:"spin 0.8s linear infinite" }} />
              <div style={{ textAlign:"center" }}>
                <div style={{ fontSize:14, color:"#e2e8f0", fontWeight:600, marginBottom:4 }}>Generating AI Fix...</div>
                <div style={{ fontSize:12, color:"#475569" }}>Analyzing vulnerability and crafting a fix</div>
              </div>
              <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
            </div>
          )}
          {!loading && error && (
            <div style={{ background:"rgba(230,57,70,0.08)", border:"1px solid rgba(230,57,70,0.25)", borderRadius:10, padding:"20px", textAlign:"center" }}>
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
              <div style={{ display:"flex", gap:8, background:"rgba(255,255,255,0.02)", border:"1px solid rgba(255,255,255,0.06)", borderRadius:8, padding:"10px 14px", marginTop:4 }}>
                <span style={{ fontSize:14, flexShrink:0 }}>🤖</span>
                <span style={{ fontSize:11, color:"#475569", lineHeight:1.6 }}>
                  This fix was generated by AI based on the vulnerability pattern and code snippet. Always review and test changes before deploying to production.
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div style={{ padding:"14px 22px", borderTop:"1px solid rgba(255,255,255,0.07)", display:"flex", justifyContent:"flex-end", gap:10, flexShrink:0 }}>
          <button onClick={onClose} style={{ background:"rgba(255,255,255,0.05)", border:"1px solid rgba(255,255,255,0.10)", borderRadius:7, color:"#94a3b8", fontSize:13, padding:"8px 20px", cursor:"pointer", fontWeight:600 }}>
            Close
          </button>
          {!loading && !error && fixText && (
            <button onClick={() => navigator.clipboard?.writeText(fixText)} style={{ background:`linear-gradient(135deg, ${SEV_COLOR[sev]}cc, ${SEV_COLOR[sev]})`, border:"none", borderRadius:7, color:"#fff", fontSize:13, padding:"8px 20px", cursor:"pointer", fontWeight:600, boxShadow:`0 2px 12px ${SEV_COLOR[sev]}44` }}>
              📋 Copy Fix
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

// ── GitHub button ─────────────────────────────────────────────────────────────
function GitHubBtn({ url, small = false }) {
  if (!url) return null;
  return (
    <a href={url} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()}
      style={{ display:"inline-flex", alignItems:"center", gap:5, background:"#24292e", color:"#fff", borderRadius:6, padding: small ? "3px 9px" : "5px 12px", fontSize: small ? 11 : 12, fontWeight:600, textDecoration:"none", whiteSpace:"nowrap", flexShrink:0, border:"1px solid rgba(255,255,255,0.15)", transition:"background 0.15s" }}
      onMouseEnter={e => e.currentTarget.style.background="#2f363d"}
      onMouseLeave={e => e.currentTarget.style.background="#24292e"}
    >
      <svg width={small ? 12 : 14} height={small ? 12 : 14} viewBox="0 0 16 16" fill="currentColor">
        <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
      </svg>
      View in GitHub →
    </a>
  );
}

// ── APK-only badge (clickable) ────────────────────────────────────────────────
function ApkOnlyBadge({ onClick }) {
  return (
    <span
      onClick={e => { e.stopPropagation(); onClick && onClick(); }}
      title="Click to view decompiled source"
      style={{
        display:      "inline-flex",
        alignItems:   "center",
        gap:          4,
        fontSize:     11,
        fontWeight:   700,
        color:        "#f97316",
        background:   "rgba(249,115,22,0.10)",
        border:       "1px solid rgba(249,115,22,0.35)",
        borderRadius: 6,
        padding:      "4px 10px",
        whiteSpace:   "nowrap",
        flexShrink:   0,
        cursor:       "pointer",
        transition:   "background 0.15s, border-color 0.15s",
        userSelect:   "none",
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

// ── Keyword helpers ───────────────────────────────────────────────────────────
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

// ── Normalize snippet ─────────────────────────────────────────────────────────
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

// ── Code Snippet Viewer ───────────────────────────────────────────────────────
function CodeSnippet({ filePath, lineNumber, codeSnippet, vulnName, githubUrl }) {
  if (!codeSnippet && !filePath) return null;

  const rows     = normalizeSnippet(codeSnippet);
  const keywords = getVulnKeywords(vulnName);

  const resolvedLineNumber = lineNumber
    ?? rows.find(r => r.is_vulnerable)?.line
    ?? null;

  return (
    <div style={{
      marginTop: 14, borderRadius: 8, overflow: "hidden",
      border: "1px solid rgba(230,57,70,0.25)", background: "#0d1117",
      fontFamily: "'JetBrains Mono','Fira Code','Courier New',monospace",
    }}>
      {filePath && (
        <div style={{
          background: "rgba(230,57,70,0.10)",
          borderBottom: "1px solid rgba(230,57,70,0.20)",
          padding: "7px 14px", display: "flex", alignItems: "center",
          gap: 8, flexWrap: "wrap",
        }}>
          <span style={{ fontSize: 12, color: "#e2e8f0" }}>📄</span>
          <span style={{ fontSize: 11, color: "#93c5fd", fontWeight: 600, wordBreak: "break-all" }}>
            {filePath}
          </span>
          <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            {resolvedLineNumber && (
              <span style={{
                display: "inline-flex", alignItems: "center", gap: 5,
                fontSize: 11, color: "#fff", background: "#E63946",
                borderRadius: 5, padding: "3px 10px", fontWeight: 800,
                whiteSpace: "nowrap", boxShadow: "0 0 8px rgba(230,57,70,0.5)",
              }}>
                ⚠ Line {resolvedLineNumber}
              </span>
            )}
            {/* APK-only notice inside snippet viewer (non-clickable, just info) */}
            {!githubUrl && (
              <span style={{
                display:"inline-flex", alignItems:"center", gap:4,
                fontSize:10, fontWeight:700, color:"#f97316",
                background:"rgba(249,115,22,0.10)",
                border:"1px solid rgba(249,115,22,0.30)",
                borderRadius:5, padding:"3px 8px", whiteSpace:"nowrap",
              }}>
                📦 APK decompiled
              </span>
            )}
          </div>
        </div>
      )}

      {rows.length > 0 ? (
        <div style={{ overflowX: "auto", padding: "10px 0" }}>
          {rows.map((row, idx) => {
            const parts = row.is_vulnerable
              ? highlightKeywords(row.content, keywords)
              : [{ text: row.content, highlight: false }];

            return (
              <div key={idx} style={{
                display: "flex", alignItems: "flex-start",
                padding: "1px 14px",
                background: row.is_vulnerable ? "rgba(230,57,70,0.12)" : "transparent",
                borderLeft: row.is_vulnerable ? "3px solid #E63946" : "3px solid transparent",
                minWidth: "max-content",
              }}>
                <span style={{
                  fontSize: 11, lineHeight: 1.7,
                  color: row.is_vulnerable ? "#E63946" : "#3d444d",
                  userSelect: "none", minWidth: 32, textAlign: "right",
                  marginRight: 12, flexShrink: 0,
                }}>
                  {row.line ?? ""}
                </span>
                <span style={{
                  fontSize: 12, lineHeight: 1.7,
                  color: row.is_vulnerable ? "#fca5a5" : "#8b949e",
                  whiteSpace: "pre", userSelect: "text",
                }}>
                  {parts.map((p, i) =>
                    p.highlight ? (
                      <mark key={i} style={{
                        background: "#E63946", color: "#fff",
                        borderRadius: 3, padding: "0 3px",
                        fontWeight: 800, boxShadow: "0 0 6px rgba(230,57,70,0.6)",
                      }}>
                        {p.text}
                      </mark>
                    ) : (
                      <span key={i}>{p.text}</span>
                    )
                  )}
                </span>
                {row.is_vulnerable && resolvedLineNumber && (
                  <span style={{
                    marginLeft: 12, fontSize: 10, color: "#fff",
                    background: "#E63946", borderRadius: 4,
                    padding: "1px 8px", whiteSpace: "nowrap",
                    alignSelf: "center", fontWeight: 800,
                    boxShadow: "0 0 6px rgba(230,57,70,0.4)",
                  }}>
                    ⚠ line {resolvedLineNumber}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <div style={{ padding: "10px 14px", color: "#3d444d", fontSize: 11, fontStyle: "italic" }}>
          ⚠ Code preview not available for compiled binary sources.
        </div>
      )}
    </div>
  );
}

// ── Repo Scan Banner ──────────────────────────────────────────────────────────
function RepoScanBanner() {
  const [expanded, setExpanded] = useState(false);
  const reasons = [
    { icon:"📦", title:"Third-party library code",      detail:"An APK bundles every dependency — OkHttp, Retrofit, Firebase SDK, etc. Your repo only has your own source files." },
    { icon:"⚙️", title:"Compiled & generated files",    detail:"At build time, Android generates BuildConfig.java, R.java, and a merged AndroidManifest.xml that don't exist in your repo." },
    { icon:"🔍", title:"DEX bytecode string extraction", detail:"APK scans extract every printable string from compiled DEX bytecode, including strings built by concatenation at runtime." },
    { icon:"🔓", title:"JADX decompilation",             detail:"APK scans run JADX to decompile bytecode back into readable Java, revealing code paths that differ from original Kotlin source." },
  ];
  return (
    <div style={{ background:"linear-gradient(135deg,#1a2332,#1e2a3a)", border:"1px solid #2d4a6e", borderLeft:"3px solid #3b82f6", borderRadius:10, padding:"14px 18px", marginBottom:20 }}>
      <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", gap:12, flexWrap:"wrap" }}>
        <div style={{ display:"flex", alignItems:"center", gap:10 }}>
          <div style={{ width:34, height:34, background:"rgba(59,130,246,0.15)", borderRadius:8, display:"flex", alignItems:"center", justifyContent:"center", fontSize:16, flexShrink:0 }}>🔬</div>
          <div>
            <div style={{ color:"#93c5fd", fontWeight:600, fontSize:13 }}>Source Code Scan</div>
            <div style={{ color:"#475569", fontSize:11, marginTop:2 }}>Results may differ from an APK upload of the same app</div>
          </div>
        </div>
        <button onClick={() => setExpanded(v => !v)} style={{ background:"rgba(59,130,246,0.10)", border:"1px solid rgba(59,130,246,0.30)", borderRadius:6, color:"#60a5fa", fontSize:11, padding:"5px 12px", cursor:"pointer" }}>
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
          <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(200px,1fr))", gap:8 }}>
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

// ── GitHub Repo Banner ────────────────────────────────────────────────────────
function GithubRepoBanner({ repoUrl, branch, apkCount, repoCount }) {
  if (!repoUrl) return null;
  const parts = repoUrl.replace("https://github.com/", "").split("/");
  const owner = parts[0];
  const repo  = parts[1];
  return (
    <div style={{ display:"flex", alignItems:"center", gap:12, background:"rgba(36,41,46,0.8)", border:"1px solid rgba(255,255,255,0.10)", borderRadius:10, padding:"12px 16px", marginBottom:20, flexWrap:"wrap" }}>
      <svg width="20" height="20" viewBox="0 0 16 16" fill="#e2e8f0">
        <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
      </svg>
      <div style={{ flex:1 }}>
        <div style={{ fontSize:11, color:"#64748b", marginBottom:2 }}>Linked Repository</div>
        <a href={repoUrl} target="_blank" rel="noopener noreferrer" style={{ fontSize:14, fontWeight:700, color:"#e2e8f0", textDecoration:"none" }}>{owner}/{repo}</a>
        <span style={{ marginLeft:8, fontSize:11, color:"#475569", background:"rgba(255,255,255,0.05)", border:"1px solid rgba(255,255,255,0.08)", borderRadius:4, padding:"1px 7px" }}>{branch || "main"}</span>
      </div>
      <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
        {apkCount > 0 && <span style={{ fontSize:11, color:"#f97316", background:"rgba(249,115,22,0.10)", border:"1px solid rgba(249,115,22,0.20)", borderRadius:5, padding:"3px 10px", fontWeight:600 }}>📦 {apkCount} APK {apkCount === 1 ? "finding" : "findings"}</span>}
        {repoCount > 0 && <span style={{ fontSize:11, color:"#60a5fa", background:"rgba(96,165,250,0.10)", border:"1px solid rgba(96,165,250,0.20)", borderRadius:5, padding:"3px 10px", fontWeight:600 }}>📂 {repoCount} repo {repoCount === 1 ? "finding" : "findings"}</span>}
      </div>
      <a href={repoUrl} target="_blank" rel="noopener noreferrer" style={{ fontSize:12, fontWeight:600, color:"#60a5fa", textDecoration:"none", whiteSpace:"nowrap" }}>Open Repo →</a>
    </div>
  );
}

// ── Most Threatened Files ─────────────────────────────────────────────────────
function ThreatenedFiles({ files, repoUrl, branch }) {
  const [show, setShow] = useState(true);
  if (!files || files.length === 0) return null;
  return (
    <div style={{ marginBottom:20 }}>
      <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:10, cursor:"pointer" }} onClick={() => setShow(v => !v)}>
        <span style={{ fontSize:15 }}>📊</span>
        <span style={{ fontSize:14, fontWeight:700, color:"#e2e8f0", flex:1 }}>Most Threatened Files</span>
        <span style={{ fontSize:11, color:"#475569" }}>{show ? "▲" : "▼"}</span>
      </div>
      {show && (
        <div style={{ display:"flex", flexDirection:"column", gap:6 }}>
          {files.map((f, i) => {
            const ghUrl = f.github_url || (repoUrl ? buildGithubUrl(repoUrl, branch, f.file_path, null) : null);
            return (
              <div key={i} style={{ display:"flex", alignItems:"center", gap:10, background:"rgba(255,255,255,0.03)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:8, padding:"9px 12px", flexWrap:"wrap" }}>
                <span style={{ fontWeight:700, color:"#475569", fontSize:12, width:22, textAlign:"right" }}>#{i+1}</span>
                <div style={{ flex:1, minWidth:0 }}>
                  <div style={{ fontWeight:600, fontSize:12, color:"#e2e8f0", fontFamily:"monospace", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>{f.file}</div>
                  <div style={{ fontSize:10, color:"#475569", fontFamily:"monospace", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>{f.file_path}</div>
                </div>
                <div style={{ display:"flex", gap:4, flexShrink:0, flexWrap:"wrap" }}>
                  {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => f.counts?.[s] > 0 ? (
                    <span key={s} style={{ background:SEV_COLOR[s]+"22", color:SEV_COLOR[s], border:`1px solid ${SEV_COLOR[s]}44`, borderRadius:4, padding:"1px 7px", fontSize:10, fontWeight:700 }}>
                      {f.counts[s]} {s}
                    </span>
                  ) : null)}
                </div>
                {ghUrl && <GitHubBtn url={ghUrl} small />}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ── Risk Score Card ───────────────────────────────────────────────────────────
function RiskScoreSection({ score, level, sevCounts }) {
  const [showFormula, setShowFormula] = useState(false);
  const penalties = { CRITICAL:25, HIGH:10, MEDIUM:4, LOW:1 };
  const total = Object.entries(penalties).reduce((sum, [s, p]) => sum + (sevCounts[s] || 0) * p, 0);
  const levelColors = {
    CRITICAL: { bg:"rgba(230,57,70,0.10)",  border:"rgba(230,57,70,0.30)",  text:"#E63946" },
    HIGH:     { bg:"rgba(249,115,22,0.10)", border:"rgba(249,115,22,0.30)", text:"#f97316" },
    MEDIUM:   { bg:"rgba(234,179,8,0.10)",  border:"rgba(234,179,8,0.30)",  text:"#eab308" },
    LOW:      { bg:"rgba(16,185,129,0.10)", border:"rgba(16,185,129,0.30)", text:"#10b981" },
  };
  const lc = levelColors[level] || levelColors.LOW;
  return (
    <div style={{ marginBottom:20 }}>
      <div style={{ background:lc.bg, border:`1px solid ${lc.border}`, borderRadius:12, padding:"18px 20px", display:"flex", alignItems:"center", gap:20, flexWrap:"wrap", marginBottom:8 }}>
        <div style={{ textAlign:"center" }}>
          <div style={{ fontSize:44, fontWeight:900, color:lc.text, lineHeight:1 }}>{score}</div>
          <div style={{ fontSize:10, color:"#475569", marginTop:2 }}>/ 100</div>
        </div>
        <div>
          <div style={{ fontSize:20, fontWeight:800, color:lc.text }}>{level} RISK</div>
          <div style={{ fontSize:12, color:"#64748b", marginTop:2 }}>Combined vulnerability risk score</div>
        </div>
        <div style={{ marginLeft:"auto", display:"flex", gap:8, flexWrap:"wrap" }}>
          {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => (sevCounts[s] || 0) > 0 && (
            <div key={s} style={{ background:SEV_COLOR[s]+"18", border:`1px solid ${SEV_COLOR[s]}33`, borderRadius:8, padding:"6px 12px", textAlign:"center" }}>
              <div style={{ fontSize:18, fontWeight:800, color:SEV_COLOR[s] }}>{sevCounts[s]}</div>
              <div style={{ fontSize:9, fontWeight:700, color:SEV_COLOR[s] }}>{s}</div>
            </div>
          ))}
        </div>
      </div>
      <button onClick={() => setShowFormula(v => !v)} style={{ background:"none", border:"none", color:"#475569", fontSize:11, cursor:"pointer", padding:"4px 0", display:"flex", alignItems:"center", gap:4 }}>
        📐 How is this score calculated? {showFormula ? "▲" : "▼"}
      </button>
      {showFormula && (
        <div style={{ marginTop:8, background:"rgba(255,255,255,0.02)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:8, padding:"12px 14px" }}>
          <p style={{ fontSize:12, color:"#94a3b8", marginBottom:8 }}>Each vulnerability adds a fixed penalty:</p>
          <div style={{ fontFamily:"monospace", background:"#0d1117", borderRadius:6, padding:"10px 12px", fontSize:12, color:"#d4d4d4" }}>
            {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => (sevCounts[s] || 0) > 0 && (
              <div key={s} style={{ color:SEV_COLOR[s] }}>{sevCounts[s]} × {penalties[s]} = {(sevCounts[s]||0)*penalties[s]} pts ({s})</div>
            ))}
            <div style={{ borderTop:"1px solid #30363d", marginTop:6, paddingTop:6, color:"#e2e8f0" }}>Total penalty = {total}</div>
            <div style={{ color:"#4ade80", fontWeight:700 }}>Score = 100 − {total} = {score}</div>
          </div>
          <p style={{ fontSize:11, color:"#475569", marginTop:8 }}>75–100 = LOW &nbsp;|&nbsp; 50–74 = MEDIUM &nbsp;|&nbsp; 25–49 = HIGH &nbsp;|&nbsp; 0–24 = CRITICAL</p>
        </div>
      )}
    </div>
  );
}

// ── Single Vulnerability Card ─────────────────────────────────────────────────
function VulnCard({ v, i, repoUrl, branch }) {
  const [isExpanded, setIsExpanded]         = useState(false);
  const [showFixModal, setShowFixModal]     = useState(false);
  const [showApkModal, setShowApkModal]     = useState(false);
  // ← DAGDAG ITO:
  console.log(v.title, {
    finding_source: v.finding_source,
    file_path: v.file_path || v.file,
    github_url: v.github_url,
    isApkFinding: v.finding_source === "apk" || isJadxPath(v.file_path || v.file),  });


  const rawGhUrl = (v.github_url && v.github_url !== "null" && v.github_url !== "undefined")
    ? v.github_url : null;

  const filePath = v.file_path || v.file || "";

  // A finding is APK-only if:
  // 1. Explicitly tagged as "apk" by backend
  // 2. Path is JADX/DEX (decompiled) — regardless of backend tag
  // 3. No finding_source and no github_url
  const isApkFinding =
    v.finding_source === "apk"
    || isJadxPath(filePath)
    || /^classes\d*\.dex/i.test(filePath);

  // For repo findings: use backend URL if valid, else build from path
  // Never generate a GitHub URL for APK/JADX findings
  const resolvedLine = (() => {
  if (/androidmanifest/i.test(filePath)) return null;
  if (v.line_number) return v.line_number;
  const rows = normalizeSnippet(v.code_snippet);
  return rows.find(r => r.is_vulnerable)?.line ?? null;
})();

const ghUrl = (() => {
  // Always use backend-provided github_url if available (even for APK findings)
  if (rawGhUrl && !isThirdPartyPath(rawGhUrl)) {
    return resolvedLine ? `${rawGhUrl}#L${resolvedLine}` : rawGhUrl;
  }
  // For APK/JADX findings with no backend URL — no GitHub link
  if (isApkFinding) return null;
  // For repo findings — build URL from file path
  return buildGithubUrl(repoUrl, branch, filePath, resolvedLine);
})();

  const displayPath = filePath
    .replace(/^repo\//, "")
    .replace(/^jadx\/sources\//, "")
    .replace(/^jadx\/resources\//, "")
    .replace(/^jadx\//, "");

  const sev = v.severity || "LOW";

  return (
    <>
      {/* Modals — zIndex stacking: ApkModal(1100) > FixModal(1000) */}
      {showApkModal && (
        <ApkSourceModal vuln={v} onClose={() => setShowApkModal(false)} />
      )}
      {showFixModal && (
        <HowToFixModal vuln={v} onClose={() => setShowFixModal(false)} />
      )}

      <div style={{ border:"1px solid rgba(255,255,255,0.07)", borderLeft:`3px solid ${SEV_COLOR[sev] || "#475569"}`, borderRadius:8, background:"rgba(255,255,255,0.02)", marginBottom:8, overflow:"hidden", transition:"background 0.15s" }}>

        {/* ── Card Header ── */}
        <div style={{ padding:"12px 14px", cursor:"pointer", display:"flex", alignItems:"flex-start", gap:10 }} onClick={() => setIsExpanded(v => !v)}>
          <div style={{ flex:1, minWidth:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:8, flexWrap:"wrap", marginBottom: displayPath ? 5 : 0 }}>
              <span style={{ background:SEV_COLOR[sev]+"22", color:SEV_COLOR[sev], border:`1px solid ${SEV_COLOR[sev]}44`, borderRadius:5, padding:"2px 9px", fontSize:11, fontWeight:700, flexShrink:0 }}>
                {SEV_ICON[sev]} {sev}
              </span>
              <span style={{ fontWeight:600, fontSize:13, color:"#e2e8f0" }}>
                {v.title || v.name || `Vulnerability #${i + 1}`}
              </span>
              {v.cwe_id && (
                <span style={{ fontSize:10, color:"#475569", background:"rgba(255,255,255,0.05)", border:"1px solid rgba(255,255,255,0.08)", borderRadius:4, padding:"1px 6px", flexShrink:0 }}>
                  {v.cwe_id}
                </span>
              )}
            </div>
            {displayPath && (
              <div style={{ fontSize:11, color:"#475569", fontFamily:"monospace", display:"flex", alignItems:"center", gap:5, flexWrap:"wrap" }}>
                <span style={{ color:"#374151" }}>📄</span>
                <span style={{ color:"#64748b", wordBreak:"break-all" }}>{displayPath}</span>
                {v.line_number && (
                  <span style={{ background:"rgba(230,57,70,0.15)", color:"#E63946", borderRadius:4, padding:"0px 6px", fontSize:10, fontWeight:700, flexShrink:0 }}>
                    line {v.line_number}
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Right: How to Fix + GitHub or APK badge + toggle */}
          <div style={{ display:"flex", alignItems:"center", gap:8, flexShrink:0 }}>
            <button
              onClick={(e) => { e.stopPropagation(); setShowFixModal(true); }}
              style={{ display:"inline-flex", alignItems:"center", gap:5, background:"linear-gradient(135deg, rgba(99,102,241,0.15), rgba(139,92,246,0.15))", color:"#a78bfa", border:"1px solid rgba(139,92,246,0.35)", borderRadius:6, padding:"5px 11px", fontSize:12, fontWeight:600, cursor:"pointer", whiteSpace:"nowrap", flexShrink:0, transition:"all 0.15s" }}
              onMouseEnter={e => { e.currentTarget.style.background="linear-gradient(135deg, rgba(99,102,241,0.28), rgba(139,92,246,0.28))"; e.currentTarget.style.borderColor="rgba(139,92,246,0.6)"; }}
              onMouseLeave={e => { e.currentTarget.style.background="linear-gradient(135deg, rgba(99,102,241,0.15), rgba(139,92,246,0.15))"; e.currentTarget.style.borderColor="rgba(139,92,246,0.35)"; }}
            >
              🔧 How to Fix
            </button>

           {/* GitHub button + APK badge — can show BOTH if APK finding has a github_url */}
{ghUrl && <GitHubBtn url={ghUrl} />}
{isApkFinding && (
  <ApkOnlyBadge onClick={() => setShowApkModal(true)} />
)}


            <span style={{ color:"#475569", fontSize:11, userSelect:"none" }}>{isExpanded ? "▲" : "▼"}</span>
          </div>
        </div>

        {/* ── Expanded Body ── */}
        {isExpanded && (
          <div style={{ borderTop:"1px solid rgba(255,255,255,0.05)", padding:"14px", background:"rgba(0,0,0,0.25)" }}>
            {v.owasp && (
              <div style={{ marginBottom:10 }}>
                <div style={{ fontSize:10, fontWeight:700, color:"#475569", textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:3 }}>OWASP</div>
                <div style={{ fontSize:13, color:"#94a3b8" }}>{v.owasp}</div>
              </div>
            )}
            {v.description && (
              <div style={{ marginBottom:10 }}>
                <div style={{ fontSize:10, fontWeight:700, color:"#475569", textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:3 }}>Description</div>
                <div style={{ fontSize:13, color:"#94a3b8", lineHeight:1.6 }}>{v.description}</div>
              </div>
            )}
            {v.recommendation && (
              <div style={{ marginBottom:10, background:"rgba(16,185,129,0.05)", border:"1px solid rgba(16,185,129,0.15)", borderRadius:7, padding:"10px 12px" }}>
                <div style={{ fontSize:10, fontWeight:700, color:"#10b981", textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:3 }}>💡 Quick Fix</div>
                <div style={{ fontSize:13, color:"#94a3b8", lineHeight:1.6 }}>{v.recommendation}</div>
              </div>
            )}
            {(v.cvss_score || v.cwe_id) && (
              <div style={{ display:"flex", gap:12, flexWrap:"wrap", marginBottom:10 }}>
                {v.cvss_score && <span style={{ fontSize:12, color:"#475569" }}><strong style={{ color:"#64748b" }}>CVSS:</strong> {v.cvss_score}</span>}
                {v.cwe_id     && <span style={{ fontSize:12, color:"#475569" }}><strong style={{ color:"#64748b" }}>CWE:</strong> {v.cwe_id}</span>}
              </div>
            )}
            {v.files?.length > 0 && (
              <div style={{ marginBottom:10 }}>
                <div style={{ fontSize:11, color:"#475569", fontWeight:600, marginBottom:6, textTransform:"uppercase", letterSpacing:"0.05em" }}>
                  📄 Found in {v.files.length} file{v.files.length !== 1 ? "s" : ""}
                </div>
                {v.files.slice(0, 5).map((f, fi) => {
                  const parts = f.split("/");
                  const filename = parts[parts.length - 1];
                  const dir = parts.slice(0, -1).join("/");
                  return (
                    <div key={fi} style={{ display:"flex", alignItems:"center", gap:8, background:"rgba(255,255,255,0.03)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:6, padding:"5px 10px", fontFamily:"monospace", marginBottom:3 }}>
                      <span style={{ fontSize:11, color:"#475569" }}>{dir ? dir + "/" : ""}</span>
                      <span style={{ fontSize:11, color:"#93c5fd", fontWeight:600 }}>{filename}</span>
                    </div>
                  );
                })}
                {v.files.length > 5 && <div style={{ fontSize:11, color:"#475569", padding:"3px 10px" }}>+{v.files.length - 5} more files</div>}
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

            {/* AI Fix CTA */}
            <div
              onClick={() => setShowFixModal(true)}
              style={{ marginTop:14, display:"flex", alignItems:"center", gap:10, background:"linear-gradient(135deg,rgba(99,102,241,0.08),rgba(139,92,246,0.08))", border:"1px solid rgba(139,92,246,0.20)", borderRadius:8, padding:"10px 14px", cursor:"pointer", transition:"border-color 0.15s" }}
              onMouseEnter={e => e.currentTarget.style.borderColor="rgba(139,92,246,0.45)"}
              onMouseLeave={e => e.currentTarget.style.borderColor="rgba(139,92,246,0.20)"}
            >
              <span style={{ fontSize:20 }}>🤖</span>
              <div style={{ flex:1 }}>
                <div style={{ fontSize:12, fontWeight:700, color:"#a78bfa" }}>Get AI-Powered Fix</div>
                <div style={{ fontSize:11, color:"#475569", marginTop:1 }}>Claude will analyze this vulnerability and generate a step-by-step fix with code</div>
              </div>
              <span style={{ fontSize:18, color:"#7c3aed" }}>→</span>
            </div>
          </div>
        )}
      </div>
    </>
  );
}

// ── Findings Section ──────────────────────────────────────────────────────────
function FindingsSection({ title, icon, findings, repoUrl, branch, emptyMsg }) {
  const [collapsed, setCollapsed] = useState(false);
  const counts = findings.reduce((acc, v) => {
    acc[v.severity] = (acc[v.severity] || 0) + 1;
    return acc;
  }, {});

  return (
    <div style={{ marginBottom:24 }}>
      <div style={{ display:"flex", alignItems:"center", gap:10, cursor:"pointer", marginBottom:12, padding:"10px 14px", background:"rgba(255,255,255,0.02)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:8 }} onClick={() => setCollapsed(!collapsed)}>
        <span style={{ fontSize:18 }}>{icon}</span>
        <span style={{ fontSize:14, fontWeight:700, color:"#e2e8f0", flex:1 }}>
          {title}
          <span style={{ marginLeft:8, fontSize:12, fontWeight:500, color:"#475569" }}>
            ({findings.length} {findings.length === 1 ? "finding" : "findings"})
          </span>
        </span>
        <div style={{ display:"flex", gap:5, flexWrap:"wrap" }}>
          {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => counts[s] ? (
            <span key={s} style={{ background:SEV_COLOR[s]+"22", color:SEV_COLOR[s], border:`1px solid ${SEV_COLOR[s]}44`, borderRadius:4, padding:"1px 7px", fontSize:10, fontWeight:700 }}>
              {counts[s]} {s}
            </span>
          ) : null)}
        </div>
        <span style={{ color:"#475569", fontSize:11 }}>{collapsed ? "▼" : "▲"}</span>
      </div>
      {!collapsed && (
        findings.length === 0 ? (
          <div style={{ textAlign:"center", padding:"20px", color:"#475569", background:"rgba(255,255,255,0.02)", border:"1px solid rgba(255,255,255,0.07)", borderRadius:8, fontSize:13 }}>
            ✅ {emptyMsg}
          </div>
        ) : (
          findings.map((v, i) => <VulnCard key={i} v={v} i={i} repoUrl={repoUrl} branch={branch} />)
        )
      )}
    </div>
  );
}

// ── Scanning screen ───────────────────────────────────────────────────────────
function ScanningScreen({ filename }) {
  const [currentStep, setCurrentStep] = useState(0);
  const [progress,    setProgress]    = useState(0);
  const [dots,        setDots]        = useState("");

  const steps = [
    { icon:"📦", label:"Unpacking APK archive",          duration:6000  },
    { icon:"🔑", label:"Extracting permissions",          duration:5000  },
    { icon:"⚙️", label:"Decompiling DEX bytecode",        duration:18000 },
    { icon:"🔍", label:"Scanning Java source code",       duration:18000 },
    { icon:"🧬", label:"Matching vulnerability patterns", duration:10000 },
    { icon:"📊", label:"Calculating risk score",          duration:5000  },
    { icon:"✅", label:"Finalizing report",               duration:3000  },
  ];

  const totalDuration = steps.reduce((a, s) => a + s.duration, 0);

  useEffect(() => {
    let elapsed = 0;
    const timers = [];
    steps.forEach((step, i) => {
      const t = setTimeout(() => setCurrentStep(i), elapsed);
      timers.push(t);
      elapsed += step.duration;
    });
    const progressInterval = setInterval(() => {
      setProgress(prev => Math.min(prev + (100 / (totalDuration / 100)), 97));
    }, 100);
    const dotsInterval = setInterval(() => {
      setDots(d => (d.length >= 3 ? "" : d + "."));
    }, 400);
    return () => {
      timers.forEach(clearTimeout);
      clearInterval(progressInterval);
      clearInterval(dotsInterval);
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div style={{ width:"100%", maxWidth:620, margin:"0 auto", background:"#1A1A1A", borderRadius:24, border:"1px solid rgba(230,57,70,0.2)", overflow:"hidden" }}>
      <div style={{ background:"linear-gradient(135deg,#1a0505,#2d0a0a 40%,#3d1010)", padding:"40px 36px 32px", display:"flex", flexDirection:"column", alignItems:"center", gap:18 }}>
        <div style={{ fontSize:48 }}>{steps[currentStep]?.icon}</div>
        <div style={{ textAlign:"center" }}>
          <div style={{ fontSize:21, fontWeight:800, color:"#F1FAEE" }}>Scanning in Progress</div>
          <div style={{ fontSize:12, color:"rgba(241,250,238,0.60)", marginTop:6 }}>{filename || "application.apk"}</div>
        </div>
        <div style={{ width:"100%", maxWidth:420 }}>
          <div style={{ display:"flex", justifyContent:"space-between", marginBottom:8 }}>
            <span style={{ fontSize:11, color:"rgba(241,250,238,0.50)" }}>{steps[currentStep]?.label}{dots}</span>
            <span style={{ fontSize:13, fontWeight:800, color:"#ff6b6b" }}>{Math.round(progress)}%</span>
          </div>
          <div style={{ height:7, background:"rgba(255,255,255,0.08)", borderRadius:100, overflow:"hidden" }}>
            <div style={{ height:"100%", borderRadius:100, background:"linear-gradient(90deg,#c1121f,#E63946,#ff6b6b)", width:`${progress}%`, transition:"width 0.15s ease" }} />
          </div>
        </div>
      </div>
      <div style={{ padding:"16px 20px 20px" }}>
        {steps.map((step, i) => {
          const isDone=i<currentStep, isCurrent=i===currentStep, isPending=i>currentStep;
          return (
            <div key={i} style={{ display:"flex", alignItems:"center", gap:14, padding:"8px 12px", borderRadius:10, background:isCurrent?"rgba(230,57,70,0.08)":isDone?"rgba(255,255,255,0.02)":"transparent", opacity:isPending?0.32:1, marginBottom:4 }}>
              <div style={{ width:28, height:28, borderRadius:"50%", display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0, background:isDone?"rgba(16,185,129,0.15)":isCurrent?"rgba(230,57,70,0.15)":"rgba(255,255,255,0.05)", border:`1.5px solid ${isDone?"rgba(16,185,129,0.4)":isCurrent?"rgba(230,57,70,0.4)":"rgba(255,255,255,0.08)"}` }}>
                {isDone ? <span style={{ color:"#10b981" }}>✓</span> : <span style={{ fontSize:11, color:isCurrent?"#E63946":"rgba(255,255,255,0.2)", fontWeight:700 }}>{isCurrent?"●":i+1}</span>}
              </div>
              <span style={{ fontSize:13, color:isCurrent?"#ff6b6b":isDone?"#8D99AE":"#4a5568" }}>{step.icon} {step.label}</span>
              {isDone    && <span style={{ marginLeft:"auto", fontSize:10, color:"#10b981", fontWeight:700 }}>DONE</span>}
              {isCurrent && <span style={{ marginLeft:"auto", fontSize:10, color:"#E63946", fontWeight:700 }}>ACTIVE</span>}
            </div>
          );
        })}
      </div>
    </div>
  );
}

const PROCESSING_STATUSES = new Set(["pending","queued","processing","uploaded","running"]);

// ── Main Results component ────────────────────────────────────────────────────
export default function Results({ user }) {
  const [searchParams] = useSearchParams();
  const navigate       = useNavigate();
  const scanId         = searchParams.get("scan_id");

  const [scanMap, setScanMap]             = useState({});
  const [loadingIds, setLoadingIds]       = useState({});
  const [errorIds, setErrorIds]           = useState({});
  const [activeTab, setActiveTab]         = useState("vulnerabilities");
  const [generatingPdf, setGeneratingPdf] = useState(false);

  const scan     = scanId ? (scanMap[scanId] || null) : null;
  const loading  = scanId ? (loadingIds[scanId] !== false) : false;
  const notFound = scanId ? !!errorIds[scanId] : false;

  useEffect(() => {
    if (!scanId) return;
    const existing = scanMap[scanId];
    if (existing && (existing.status === "COMPLETED" || existing.status === "FAILED")) return;

    let pollInterval = null;
    let cancelled    = false;

    const fetchScan = async () => {
      try {
        const res    = await getScanDetail(scanId);
        if (cancelled) return;
        const record = res.data?.record;
        const data   = res.data?.data || res.data;
        if (!data) {
          setErrorIds(prev   => ({ ...prev, [scanId]: true  }));
          setLoadingIds(prev => ({ ...prev, [scanId]: false }));
          return;
        }
        let results = data.results || {};
        if (typeof results === "string") { try { results = JSON.parse(results); } catch { results = {}; } }

        const rawName   = record?.app_name || record?.filename || results?.file_info?.name || data?.file_info?.name || "Unknown App";
        const cleanName = rawName.replace(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_/i, "");
        const status    = record?.status ?? data?.status ?? "processing";

        const githubRepoUrl = record?.github_repo_url || data?.github_repo_url || results?.github_repo_url || null;
        const githubBranch  = record?.github_branch   || data?.github_branch   || results?.github_branch   || "main";

        const scanData = {
          ...data,
          id:                    record?.id         ?? data?.id,
          user_id:               record?.user_id    ?? data?.user_id,
          filename:              record?.filename   ?? data?.filename,
          file_size:             record?.file_size  ?? data?.file_size,
          status,
          scan_type:             record?.scan_type  ?? data?.scan_type  ?? results?.scan_type ?? "apk",
          created_at:            record?.created_at ?? data?.created_at,
          risk_score:            record?.risk_score ?? results?.risk_score ?? 0,
          risk_level:            record?.risk_level ?? results?.risk_level ?? "LOW",
          github_repo_url:       githubRepoUrl,
          github_branch:         githubBranch,
          apk_findings:          results?.apk_findings          || [],
          repo_findings:         results?.repo_findings         || [],
          most_threatened_files: results?.most_threatened_files || [],
          vulnerabilities:       results?.vulnerabilities || data?.vulnerabilities || [],
          permissions:           results?.permissions     || data?.permissions     || [],
          summary:               results?.summary         || data?.summary         || {},
          severity_counts:       results?.summary?.severity_counts || results?.severity_counts || data?.severity_counts || {},
          app_name:              cleanName,
        };

        setScanMap(prev    => ({ ...prev, [scanId]: scanData }));
        setLoadingIds(prev => ({ ...prev, [scanId]: false   }));
        if (status === "COMPLETED" || status === "FAILED") clearInterval(pollInterval);
      } catch (err) {
        if (cancelled) return;
        setErrorIds(prev   => ({ ...prev, [scanId]: true  }));
        setLoadingIds(prev => ({ ...prev, [scanId]: false }));
        clearInterval(pollInterval);
      }
    };

    fetchScan();
    pollInterval = setInterval(fetchScan, 3000);
    return () => { cancelled = true; clearInterval(pollInterval); };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);

  const getRiskClass = (level = "") => ({ CRITICAL:"risk-critical", HIGH:"risk-high", MEDIUM:"risk-medium", LOW:"risk-low" }[level.toUpperCase()] || "risk-low");

  const exportPDF = () => {
    if (!scan) return;
    setGeneratingPdf(true);
    const vulns     = scan.vulnerabilities || [];
    const sevCounts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0 };
    vulns.forEach(v => { const s = v.severity?.toUpperCase(); if (sevCounts[s] !== undefined) sevCounts[s]++; });
    const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"/><title>Security Report</title>
<style>*{margin:0;padding:0;box-sizing:border-box;}body{font-family:sans-serif;background:#fff;color:#111;font-size:12px;}.page{padding:32px 40px;}.header{background:#0D0D0D;color:#F1FAEE;padding:28px 32px;border-radius:8px;margin-bottom:24px;display:flex;justify-content:space-between;}.header h1{font-size:24px;font-weight:700;color:#E63946;}.sev-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px;}.sev-card{border-radius:8px;padding:14px;text-align:center;}.sev-card.critical{background:#fff0f2;border:1px solid #ffb3bf;}.sev-card.high{background:#fff8e6;border:1px solid #ffd680;}.sev-card.medium{background:#fffce6;border:1px solid #ffe680;}.sev-card.low{background:#edfff5;border:1px solid #80ffb3;}.count{font-size:32px;font-weight:700;}.critical .count{color:#e02040;}.high .count{color:#c06000;}.medium .count{color:#907000;}.low .count{color:#006830;}.label{font-size:10px;color:#555;text-transform:uppercase;margin-top:4px;}.section-title{font-size:13px;font-weight:700;text-transform:uppercase;color:#0D0D0D;border-bottom:2px solid #E63946;padding-bottom:6px;margin-bottom:14px;}.vuln-item{border:1px solid #e0e8ff;border-radius:6px;padding:12px 14px;margin-bottom:10px;}.sev-badge{font-size:9px;padding:2px 8px;border-radius:3px;font-weight:700;}.sev-badge.CRITICAL{background:#ffe0e6;color:#c0002a;}.sev-badge.HIGH{background:#fff0d0;color:#a05000;}.sev-badge.MEDIUM{background:#fffccc;color:#806000;}.sev-badge.LOW{background:#e0fff0;color:#006030;}.vuln-title{font-size:13px;font-weight:700;color:#111;margin-left:8px;}.vuln-desc{font-size:11px;color:#444;line-height:1.5;margin-top:6px;}</style>
</head><body><div class="page">
<div class="header"><div><h1>⬡ VULNSCANNER</h1><div style="font-size:10px;color:#8D99AE">MOBILE APPLICATION SECURITY ASSESSMENT REPORT</div></div><div style="text-align:right;font-size:10px;color:#8D99AE;line-height:1.8"><div>Date: ${new Date().toLocaleDateString("en-US",{year:"numeric",month:"long",day:"2-digit"})}</div><div>Analyst: ${user?.name||"User"}</div></div></div>
<div class="sev-grid"><div class="sev-card critical"><div class="count">${sevCounts.CRITICAL}</div><div class="label">CRITICAL</div></div><div class="sev-card high"><div class="count">${sevCounts.HIGH}</div><div class="label">HIGH</div></div><div class="sev-card medium"><div class="count">${sevCounts.MEDIUM}</div><div class="label">MEDIUM</div></div><div class="sev-card low"><div class="count">${sevCounts.LOW}</div><div class="label">LOW</div></div></div>
<div class="section-title">Vulnerability Findings</div>
${vulns.length===0?'<p style="color:#999">No vulnerabilities detected.</p>':vulns.map(v=>`<div class="vuln-item"><div style="display:flex;align-items:center;margin-bottom:6px"><span class="sev-badge ${v.severity?.toUpperCase()}">${v.severity?.toUpperCase()}</span><span class="vuln-title">${v.title||v.name||"Unnamed"}</span></div><div class="vuln-desc">${v.description||""}</div>${v.recommendation?`<div style="font-size:11px;color:#006830;margin-top:6px">✔ ${v.recommendation}</div>`:""}</div>`).join("")}
</div></body></html>`;
    const win = window.open("","_blank");
    win.document.write(html);
    win.document.close();
    setTimeout(() => { win.print(); }, 500);
    setGeneratingPdf(false);
  };

  if (!scanId) return (
    <div className="results-main" style={{ padding:"28px 36px" }}>
      <div className="results-empty">
        <div className="empty-icon">🔍</div>
        <h2>No Scan Selected</h2>
        <p>Go to History and click "View" on a scan, or upload a new file.</p>
        <div className="empty-actions">
          <button className="btn-primary"   onClick={() => navigate("/history")}>Go to History</button>
          <button className="btn-secondary" onClick={() => navigate("/upload")}>Upload New Scan</button>
        </div>
      </div>
    </div>
  );

  if (loading && !scan) return (
    <div className="results-loading"><div className="spinner"/><p>Loading scan...</p></div>
  );

  if (notFound) return (
    <div className="results-main" style={{ padding:"28px 36px" }}>
      <div className="results-empty">
        <div className="empty-icon">⚠️</div>
        <h2>Scan Not Found</h2>
        <p>This scan may have been deleted or an error occurred.</p>
        <div className="empty-actions">
          <button className="btn-primary"   onClick={() => navigate("/history")}>Go to History</button>
          <button className="btn-secondary" onClick={() => navigate("/upload")}>Upload New Scan</button>
        </div>
      </div>
    </div>
  );

  if (!scan) return null;

  if (PROCESSING_STATUSES.has(scan.status)) return (
    <div style={{ padding:"28px 36px", background:"#0D0D0D", minHeight:"100%" }}>
      <ScanningScreen filename={scan.app_name || scan.filename} />
    </div>
  );

  const vulns      = scan.vulnerabilities        || [];
  const apkFinds   = scan.apk_findings           || [];
  const repoFinds  = scan.repo_findings          || [];
  const threatened = scan.most_threatened_files  || [];
  const perms      = scan.permissions            || [];
  const severity   = scan.summary?.severity_counts || scan.severity_counts || {};
  const isRepo     = scan.scan_type === "repo";
  const repoUrl    = scan.github_repo_url || null;
  const branch     = scan.github_branch   || "main";
  const hasNewFormat = apkFinds.length > 0 || repoFinds.length > 0;
  const totalVulns = hasNewFormat ? apkFinds.length + repoFinds.length : vulns.length;

  return (
    <div className="results-main" style={{ padding:"28px 36px" }}>

      <div className="results-header">
        <button className="back-btn" onClick={() => navigate(-1)}>← Back</button>
        <div className="results-title">
          <div className="app-icon-wrap">{isRepo ? "📦" : "📱"}</div>
          <div>
            <h1>{scan.app_name || scan.filename || "Unknown App"}</h1>
            <span className="scan-meta">ID: {scan.id} · {new Date(scan.created_at).toLocaleString()}</span>
          </div>
        </div>
        <button className="btn-export btn-export-pdf" onClick={exportPDF} disabled={generatingPdf}>
          {generatingPdf ? "⏳ Generating..." : "📄 Export PDF"}
        </button>
      </div>

      <div className="score-row">
        {["CRITICAL","HIGH","MEDIUM","LOW"].map(sev => (
          <div key={sev} className={`score-card score-card--${sev.toLowerCase()}`}>
            <div className="score-number" style={{ color:SEV_COLOR[sev] }}>{severity[sev] ?? 0}</div>
            <div className="score-label">{sev}</div>
            <div className="sev-icon">{SEV_ICON[sev]}</div>
          </div>
        ))}
        <div className="score-card score-card--permissions">
          <div className="score-number" style={{ color:"#8b5cf6" }}>{perms.length}</div>
          <div className="score-label">Permissions</div>
          <div className="sev-icon">🔑</div>
        </div>
      </div>

      <GithubRepoBanner repoUrl={repoUrl} branch={branch} apkCount={apkFinds.length} repoCount={repoFinds.length} />
      {isRepo && <RepoScanBanner />}

      <div className="results-tabs">
        <button className={`tab-btn ${activeTab === "vulnerabilities" ? "active" : ""}`} onClick={() => setActiveTab("vulnerabilities")}>
          🐛 Vulnerabilities ({totalVulns})
        </button>
        <button className={`tab-btn ${activeTab === "permissions" ? "active" : ""}`} onClick={() => setActiveTab("permissions")}>
          🔑 Permissions ({perms.length})
        </button>
        <button className={`tab-btn ${activeTab === "summary" ? "active" : ""}`} onClick={() => setActiveTab("summary")}>
          📋 Summary
        </button>
      </div>

      {activeTab === "vulnerabilities" && (
        <div className="tab-content">
          <RiskScoreSection score={scan.risk_score} level={scan.risk_level} sevCounts={severity} />
          <ThreatenedFiles files={threatened} repoUrl={repoUrl} branch={branch} />

          {hasNewFormat ? (
            <>
              <FindingsSection title="APK Findings" icon="📦" findings={apkFinds} repoUrl={repoUrl} branch={branch} emptyMsg="No vulnerabilities found in the compiled APK binary." />
              <FindingsSection title="Repository / Source Findings" icon="📂" findings={repoFinds} repoUrl={repoUrl} branch={branch} emptyMsg="No vulnerabilities found in the source code." />
            </>
          ) : (
            <>
              {vulns.length === 0 && <div className="empty-state">✅ No vulnerabilities found</div>}
              {vulns.map((v, i) => <VulnCard key={i} v={v} i={i} repoUrl={repoUrl} branch={branch} />)}
            </>
          )}
        </div>
      )}

      {activeTab === "permissions" && (
        <div className="tab-content">
          {perms.length === 0 && <div className="empty-state">No permissions data found</div>}
          <div className="perms-grid">
            {perms.map((p, i) => (
              <div key={i} className={`perm-card ${p.dangerous ? "perm-danger" : ""}`}>
                <span className="perm-icon">{p.dangerous ? "⚠" : "✓"}</span>
                <div className="perm-info">
                  <div className="perm-name">{p.name || p}</div>
                  {p.description && <div className="perm-desc">{p.description}</div>}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === "summary" && (
        <div className="tab-content">
          <div className="summary-grid">
            <div className="summary-card">
              <h3>App Information</h3>
              <div className="summary-row"><span>App Name</span><span>{scan.app_name || scan.filename || "—"}</span></div>
              <div className="summary-row"><span>Scan ID</span><span>{scan.id}</span></div>
              <div className="summary-row"><span>Scan Type</span><span>{isRepo ? "Repository" : "Binary (APK/IPA)"}</span></div>
              <div className="summary-row"><span>Status</span><span className="status-badge">{(scan.status || "COMPLETED").toUpperCase()}</span></div>
              <div className="summary-row"><span>Scanned At</span><span>{new Date(scan.created_at).toLocaleString()}</span></div>
              <div className="summary-row"><span>File Size</span><span>{scan.file_size ? (scan.file_size / 1024 / 1024).toFixed(2) + " MB" : "—"}</span></div>
              {repoUrl && (
                <div className="summary-row">
                  <span>GitHub Repo</span>
                  <a href={repoUrl} target="_blank" rel="noopener noreferrer" style={{ color:"#60a5fa", fontSize:12 }}>{repoUrl.replace("https://github.com/", "")}</a>
                </div>
              )}
            </div>
            <div className="summary-card">
              <h3>Risk Assessment</h3>
              <div className="summary-row"><span>Risk Score</span><span className={`risk-badge ${getRiskClass(scan.risk_level)}`}>{scan.risk_score ?? "-"}</span></div>
              <div className="summary-row"><span>Risk Level</span><span className={`risk-badge ${getRiskClass(scan.risk_level)}`}>{scan.risk_level || "—"}</span></div>
              <div className="summary-row"><span>Total Issues</span><span>{totalVulns}</span></div>
              <div className="summary-row"><span>APK Findings</span><span>{apkFinds.length}</span></div>
              <div className="summary-row"><span>Repo Findings</span><span>{repoFinds.length}</span></div>
              <div className="summary-row"><span>Permissions</span><span>{perms.length}</span></div>
            </div>
            <div className="summary-card">
              <h3>Severity Breakdown</h3>
              {["CRITICAL","HIGH","MEDIUM","LOW"].map(sev => (
                <div key={sev} className="summary-row">
                  <span style={{ color:SEV_COLOR[sev] }}>{SEV_ICON[sev]} {sev}</span>
                  <span style={{ color:SEV_COLOR[sev], fontWeight:700 }}>{severity[sev] ?? 0}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}