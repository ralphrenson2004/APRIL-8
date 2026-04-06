// ═══════════════════════════════════════════════════════════════════════════
// FILE: resources/js/components/CodeSnippet.jsx   (NEW FILE — create this)
//
// A reusable syntax-highlighted code snippet component.
// Import and use it in both Results.jsx and ScanHistory.jsx.
// ═══════════════════════════════════════════════════════════════════════════

import React, { useState } from "react";

/**
 * CodeSnippet
 *
 * Props:
 *   filePath    {string}  — relative path to the affected file
 *   lineNumber  {number}  — 1-based vulnerable line number
 *   snippet     {Array}   — [{ line, content, is_vulnerable }]
 *   severity    {string}  — CRITICAL | HIGH | MEDIUM | LOW
 */
export default function CodeSnippet({ filePath, lineNumber, snippet, severity }) {
  const [copied, setCopied] = useState(false);

  // Severity → accent colour
  const ACCENT = {
    CRITICAL: "#E63946",
    HIGH:     "#f97316",
    MEDIUM:   "#eab308",
    LOW:      "#10b981",
  };
  const accent = ACCENT[severity] || "#8D99AE";

  if (!filePath && !snippet?.length) return null;

  const handleCopy = () => {
    if (!snippet?.length) return;
    const text = snippet.map(l => `${String(l.line).padStart(4)} | ${l.content}`).join("\n");
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };

  return (
    <div style={{
      marginTop: 10,
      borderRadius: 8,
      overflow: "hidden",
      border: `1px solid ${accent}33`,
      background: "#0d1117",
      fontFamily: "'JetBrains Mono', 'Fira Code', 'Consolas', monospace",
      fontSize: 12,
    }}>

      {/* ── File path bar ── */}
      <div style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        padding: "6px 12px",
        background: "#161b22",
        borderBottom: `1px solid ${accent}33`,
        gap: 8,
      }}>
        {/* Left: icon + path */}
        <div style={{ display: "flex", alignItems: "center", gap: 8, overflow: "hidden" }}>
          <span style={{
            background: `${accent}22`,
            color: accent,
            borderRadius: 4,
            padding: "2px 7px",
            fontSize: 10,
            fontWeight: 700,
            letterSpacing: "0.05em",
            flexShrink: 0,
          }}>
            📄 FILE
          </span>
          <span style={{
            color: "#8b949e",
            fontSize: 11,
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}>
            {filePath || "unknown"}
          </span>
          {lineNumber != null && (
            <span style={{
              background: `${accent}22`,
              color: accent,
              borderRadius: 4,
              padding: "2px 7px",
              fontSize: 10,
              fontWeight: 700,
              flexShrink: 0,
            }}>
              Line {lineNumber}
            </span>
          )}
        </div>

        {/* Right: copy button */}
        {snippet?.length > 0 && (
          <button
            onClick={handleCopy}
            style={{
              background: "transparent",
              border: `1px solid ${copied ? "#10b981" : "#30363d"}`,
              color: copied ? "#10b981" : "#8b949e",
              borderRadius: 4,
              padding: "2px 10px",
              fontSize: 10,
              cursor: "pointer",
              flexShrink: 0,
              transition: "all 0.2s",
            }}
          >
            {copied ? "✓ Copied" : "Copy"}
          </button>
        )}
      </div>

      {/* ── Code lines ── */}
      {snippet?.length > 0 ? (
        <div style={{ overflowX: "auto" }}>
          <table style={{
            borderCollapse: "collapse",
            width: "100%",
            minWidth: "max-content",
          }}>
            <tbody>
              {snippet.map((row, i) => (
                <tr
                  key={i}
                  style={{
                    background: row.is_vulnerable
                      ? `${accent}18`
                      : "transparent",
                    borderLeft: row.is_vulnerable
                      ? `3px solid ${accent}`
                      : "3px solid transparent",
                  }}
                >
                  {/* Line number gutter */}
                  <td style={{
                    padding: "2px 12px 2px 8px",
                    textAlign: "right",
                    userSelect: "none",
                    color: row.is_vulnerable ? accent : "#3d444d",
                    fontSize: 11,
                    verticalAlign: "top",
                    minWidth: 36,
                    borderRight: "1px solid #21262d",
                  }}>
                    {row.line}
                  </td>

                  {/* Vulnerable arrow indicator */}
                  <td style={{
                    padding: "2px 6px",
                    color: accent,
                    fontSize: 11,
                    userSelect: "none",
                    verticalAlign: "top",
                    width: 14,
                  }}>
                    {row.is_vulnerable ? "▶" : " "}
                  </td>

                  {/* Code content */}
                  <td style={{
                    padding: "2px 12px 2px 0",
                    color: row.is_vulnerable ? "#f0f6fc" : "#8b949e",
                    whiteSpace: "pre",
                    verticalAlign: "top",
                    fontWeight: row.is_vulnerable ? 600 : 400,
                  }}>
                    {row.content}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        /* Fallback when we have a file path but no snippet
           (e.g. binary DEX extraction) */
        <div style={{
          padding: "10px 14px",
          color: "#3d444d",
          fontSize: 11,
          fontStyle: "italic",
        }}>
          ⚠ Code preview not available for compiled binary sources.
          The vulnerability was detected via string extraction.
        </div>
      )}
    </div>
  );
}


// ═══════════════════════════════════════════════════════════════════════════
// PATCH for Results.jsx
//
// 1. Add this import near the top of Results.jsx:
//
//      import CodeSnippet from "../components/CodeSnippet";
//
// 2. Find the expanded vuln-body section (around line 390 in your file)
//    and REPLACE the entire `{expandedVuln===i && (...)}` block with this:
// ═══════════════════════════════════════════════════════════════════════════

/*
{expandedVuln === i && (
  <div className="vuln-body">
    {v.description    && <p><strong>Description:</strong> {v.description}</p>}
    {v.recommendation && <p><strong>Recommendation:</strong> {v.recommendation}</p>}
    {v.cvss_score     && <p><strong>CVSS Score:</strong> {v.cvss_score}</p>}
    {v.cve_id         && <p><strong>CVE:</strong> {v.cve_id}</p>}

    // ── NEW: code snippet block ──
    <CodeSnippet
      filePath={v.file_path || v.file}
      lineNumber={v.line_number}
      snippet={v.code_snippet}
      severity={v.severity}
    />

    {v.count > 1 && (
      <p style={{ marginTop: 8, fontSize: 12, color: "#64748b" }}>
        ⚠ Found in {v.count} file{v.count > 1 ? "s" : ""}:{" "}
        {(v.files || []).slice(0, 3).join(", ")}
        {v.files?.length > 3 ? ` +${v.files.length - 3} more` : ""}
      </p>
    )}
  </div>
)}
*/


// ═══════════════════════════════════════════════════════════════════════════
// PATCH for ScanHistory.jsx  (inside ScanModal → detail-vuln-list section)
//
// 1. Add this import near the top of ScanHistory.jsx:
//
//      import CodeSnippet from "../components/CodeSnippet";
//
// 2. Find the `{expanded.has(i) && (...)}` block inside the filteredVulns.map
//    and REPLACE the vuln-card__body div with this:
// ═══════════════════════════════════════════════════════════════════════════

/*
{expanded.has(i) && (
  <div className="vuln-card__body">
    {v.description    && <div className="vuln-card__desc">{v.description}</div>}
    {v.recommendation && <div className="vuln-card__rec">💡 {v.recommendation}</div>}

    // ── NEW: code snippet block ──
    <CodeSnippet
      filePath={v.file_path || v.file}
      lineNumber={v.line_number}
      snippet={v.code_snippet}
      severity={v.severity}
    />

    {v.files?.length > 0 && (
      <div className="vuln-card__files">
        📄 {v.files.slice(0, 3).join(", ")}
        {v.files.length > 3 ? ` +${v.files.length - 3} more` : ""}
      </div>
    )}
  </div>
)}
*/