import React, { useState, useEffect, useRef, useCallback } from "react";
import api from "../api/api";

export const N_TYPE = {
  STARTED:   "started",
  COMPLETED: "completed",
  FAILED:    "failed",
  DELETED:   "deleted",
};

// ── Public: push a notification (call from anywhere) ─────────────────────────
export async function pushNotif({ type, title, detail, riskLevel, vulnCount, startTime, endTime }) {
  try {
    const res = await api.post("/notifications", {
      type,
      title:      title     || "Unknown",
      detail:     detail    || null,
      risk_level: riskLevel || null,
      vuln_count: vulnCount != null ? vulnCount : null,
      start_time: startTime || null,
      end_time:   endTime   || null,
    });
    console.log("[NotificationBell] pushNotif saved:", res.data);
    return res.data;
  } catch (e) {
    console.error("[NotificationBell] pushNotif error:", e);
    return null;
  }
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function fmt(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleTimeString("en-US", {
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}
function dur(start, end) {
  if (!start || !end) return null;
  const s = Math.round((new Date(end) - new Date(start)) / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60), r = s % 60;
  return r > 0 ? `${m}m ${r}s` : `${m}m`;
}
function ago(iso) {
  if (!iso) return "";
  const s = Math.round((Date.now() - new Date(iso)) / 1000);
  if (s < 60)    return `${s}s ago`;
  if (s < 3600)  return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

const META = {
  [N_TYPE.STARTED]:   { icon: "🔍", label: "SCAN STARTED",   color: "#4fc3f7" },
  [N_TYPE.COMPLETED]: { icon: "✅", label: "SCAN COMPLETED", color: "#66bb6a" },
  [N_TYPE.FAILED]:    { icon: "❌", label: "SCAN FAILED",    color: "#ef5350" },
  [N_TYPE.DELETED]:   { icon: "🗑️", label: "SCAN DELETED",   color: "#ff7043" },
};
const RISK_COLOR = {
  CRITICAL: "#ff6b6b",
  HIGH:     "#f97316",
  MEDIUM:   "#eab308",
  LOW:      "#10b981",
};

// ── localStorage key for "last seen" notification id ─────────────────────────
const SEEN_KEY = "notif_last_seen_id";

function getLastSeenId() {
  try { return parseInt(localStorage.getItem(SEEN_KEY) || "0", 10); }
  catch { return 0; }
}
function saveLastSeenId(id) {
  try { localStorage.setItem(SEEN_KEY, String(id)); }
  catch {}
}

// ── Component ─────────────────────────────────────────────────────────────────
export default function NotificationBell() {
  const [open,       setOpen]       = useState(false);
  const [items,      setItems]      = useState([]);
  const [lastSeenId, setLastSeenId] = useState(getLastSeenId);
  const panelRef                    = useRef(null);
  const pollRef                     = useRef(null);

  const reload = useCallback(async () => {
    try {
      const res  = await api.get("/notifications");
      const data = res?.data?.data ?? [];
      setItems(data);
    } catch (e) {
      console.error("[NotificationBell] reload error:", e);
    }
  }, []);

  useEffect(() => {
    reload();
    pollRef.current = setInterval(reload, 3000);
    const onVisible = () => { if (document.visibilityState === "visible") reload(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      clearInterval(pollRef.current);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [reload]);

  // Close panel on outside click
  useEffect(() => {
    if (!open) return;
    const handler = (e) => {
      if (panelRef.current && !panelRef.current.contains(e.target)) setOpen(false);
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [open]);

  // ── When bell is clicked open → mark all as seen ─────────────────────────
  const handleBellClick = () => {
    const willOpen = !open;
    setOpen(willOpen);
    if (willOpen && items.length > 0) {
      // The highest id in the current list = "seen up to here"
      const maxId = Math.max(...items.map(i => i.id ?? 0));
      saveLastSeenId(maxId);
      setLastSeenId(maxId);
    }
  };

  // ── Unread = items whose id > lastSeenId ──────────────────────────────────
  const unread = items.filter(i => (i.id ?? 0) > lastSeenId).length;

  const clearAll = async (e) => {
    e.stopPropagation();
    try {
      await api.delete("/notifications");
      setItems([]);
      saveLastSeenId(0);
      setLastSeenId(0);
    } catch (err) {
      console.error("[NotificationBell] clear error:", err);
    }
  };

  return (
    <div style={{ position: "relative" }} ref={panelRef}>
      {/* Bell Button */}
      <button
        onClick={handleBellClick}
        style={{
          position:       "relative",
          background:     open ? "rgba(255,255,255,0.1)" : "rgba(255,255,255,0.05)",
          border:         "1px solid rgba(255,255,255,0.12)",
          borderRadius:   10,
          width:          40,
          height:         40,
          cursor:         "pointer",
          display:        "flex",
          alignItems:     "center",
          justifyContent: "center",
          fontSize:       18,
          transition:     "background 0.2s",
        }}
        title="Notifications"
      >
        🔔
        {unread > 0 && (
          <span style={{
            position:       "absolute",
            top:            -4,
            right:          -4,
            background:     "#ef5350",
            color:          "#fff",
            borderRadius:   10,
            fontSize:       10,
            fontWeight:     700,
            minWidth:       17,
            height:         17,
            display:        "flex",
            alignItems:     "center",
            justifyContent: "center",
            padding:        "0 4px",
            lineHeight:     1,
            border:         "2px solid #1a1a24",
            // Subtle pulse animation to grab attention
            animation:      "notif-pulse 1.8s ease-in-out infinite",
          }}>
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>

      {/* Pulse keyframe (injected once) */}
      <style>{`
        @keyframes notif-pulse {
          0%, 100% { transform: scale(1);    box-shadow: 0 0 0 0 rgba(239,83,80,0.5); }
          50%       { transform: scale(1.15); box-shadow: 0 0 0 5px rgba(239,83,80,0);  }
        }
      `}</style>

      {/* Panel */}
      {open && (
        <div style={{
          position:      "absolute",
          top:           "calc(100% + 8px)",
          right:         0,
          width:         340,
          maxHeight:     480,
          background:    "#1a1a2e",
          border:        "1px solid rgba(255,255,255,0.1)",
          borderRadius:  14,
          boxShadow:     "0 20px 60px rgba(0,0,0,0.6)",
          zIndex:        9999,
          overflow:      "hidden",
          display:       "flex",
          flexDirection: "column",
        }}>

          {/* Header */}
          <div style={{
            display:        "flex",
            alignItems:     "center",
            justifyContent: "space-between",
            padding:        "14px 16px 10px",
            borderBottom:   "1px solid rgba(255,255,255,0.07)",
          }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span style={{ fontSize: 16 }}>🔔</span>
              <span style={{ fontWeight: 700, fontSize: 14, color: "#f0f4ff" }}>Notifications</span>
              {/* Badge inside panel header — shows total count, not unread */}
              {items.length > 0 && (
                <span style={{
                  background:   "rgba(255,255,255,0.08)",
                  color:        "#8d99ae",
                  borderRadius: 8,
                  fontSize:     10,
                  fontWeight:   700,
                  padding:      "1px 6px",
                }}>{items.length}</span>
              )}
            </div>
            {items.length > 0 && (
              <button onClick={clearAll} style={{
                background: "none",
                border:     "none",
                color:      "#8d99ae",
                cursor:     "pointer",
                fontSize:   12,
              }}>Clear all</button>
            )}
          </div>

          {/* Items */}
          <div style={{ overflowY: "auto", flex: 1 }}>
            {items.length === 0 ? (
              <div style={{
                padding:   "40px 16px",
                textAlign: "center",
                color:     "#8d99ae",
                fontSize:  13,
              }}>
                <div style={{ fontSize: 32, marginBottom: 8 }}>🔔</div>
                <div style={{ fontWeight: 600 }}>No activity yet</div>
                <div style={{ fontSize: 11, marginTop: 4 }}>Scan events will appear here</div>
              </div>
            ) : (
              items.map((item) => {
                const meta      = META[item.type] || META[N_TYPE.STARTED];
                const riskColor = RISK_COLOR[item.risk_level] || null;
                const duration  = dur(item.start_time, item.end_time);
                // Items newer than lastSeenId are "unread" — show a subtle highlight
                const isNew     = (item.id ?? 0) > lastSeenId;

                return (
                  <div
                    key={item.id}
                    style={{
                      padding:      "12px 16px",
                      borderBottom: "1px solid rgba(255,255,255,0.05)",
                      display:      "flex",
                      gap:          10,
                      transition:   "background 0.15s",
                      // Unread items get a subtle left glow
                      borderLeft:   isNew ? `3px solid ${meta.color}` : "3px solid transparent",
                      background:   isNew ? `${meta.color}08` : "transparent",
                    }}
                    onMouseEnter={e => e.currentTarget.style.background = isNew ? `${meta.color}14` : "rgba(255,255,255,0.04)"}
                    onMouseLeave={e => e.currentTarget.style.background = isNew ? `${meta.color}08` : "transparent"}
                  >
                    {/* Icon dot */}
                    <div style={{
                      width:          34,
                      height:         34,
                      borderRadius:   "50%",
                      background:     meta.color + "22",
                      border:         `1.5px solid ${meta.color}55`,
                      display:        "flex",
                      alignItems:     "center",
                      justifyContent: "center",
                      fontSize:       15,
                      flexShrink:     0,
                    }}>
                      {meta.icon}
                    </div>

                    <div style={{ flex: 1, minWidth: 0 }}>
                      {/* Type label + ago */}
                      <div style={{
                        display:        "flex",
                        alignItems:     "center",
                        justifyContent: "space-between",
                        marginBottom:   2,
                      }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                          <span style={{
                            fontSize:      10,
                            fontWeight:    700,
                            color:         meta.color,
                            letterSpacing: "0.5px",
                          }}>
                            {meta.label}
                          </span>
                          {/* NEW dot */}
                          {isNew && (
                            <span style={{
                              width:        6,
                              height:       6,
                              borderRadius: "50%",
                              background:   meta.color,
                              display:      "inline-block",
                              flexShrink:   0,
                            }} />
                          )}
                        </div>
                        <span style={{ fontSize: 10, color: "#606878" }}>{ago(item.ts)}</span>
                      </div>

                      {/* Filename */}
                      <div style={{
                        fontSize:     13,
                        fontWeight:   600,
                        color:        "#e8eaf6",
                        whiteSpace:   "nowrap",
                        overflow:     "hidden",
                        textOverflow: "ellipsis",
                        marginBottom: 2,
                      }}>
                        {item.title}
                      </div>

                      {/* Risk + vulns */}
                      {(item.risk_level || item.vuln_count != null) && (
                        <div style={{ display: "flex", gap: 6, alignItems: "center", marginBottom: 3 }}>
                          {item.risk_level && (
                            <span style={{
                              fontSize:     10,
                              fontWeight:   700,
                              color:        riskColor,
                              background:   riskColor + "22",
                              border:       `1px solid ${riskColor}44`,
                              borderRadius: 4,
                              padding:      "1px 5px",
                            }}>
                              {item.risk_level}
                            </span>
                          )}
                          {item.vuln_count != null && (
                            <span style={{ fontSize: 10, color: "#8d99ae" }}>
                              {item.vuln_count} vuln{item.vuln_count !== 1 ? "s" : ""}
                            </span>
                          )}
                        </div>
                      )}

                      {/* Detail */}
                      {item.detail && (
                        <div style={{ fontSize: 11, color: "#8d99ae", marginBottom: 3 }}>
                          {item.detail}
                        </div>
                      )}

                      {/* Timestamps */}
                      {(item.start_time || item.end_time) && (
                        <div style={{
                          fontSize:   10,
                          color:      "#606878",
                          fontFamily: "monospace",
                          display:    "flex",
                          gap:        8,
                          flexWrap:   "wrap",
                          marginTop:  2,
                        }}>
                          {item.start_time && <span>▶ {fmt(item.start_time)}</span>}
                          {item.end_time   && <span>⏹ {fmt(item.end_time)}</span>}
                          {duration        && <span>⏱ {duration}</span>}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}