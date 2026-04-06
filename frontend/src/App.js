import React, { useState, useEffect, useCallback, useRef } from "react";
import { BrowserRouter as Router, Routes, Route, Navigate, useNavigate, useLocation } from "react-router-dom";

import Dashboard from "./components/Dashboard";
import Results from "./components/Results";

import AdminLayout from "./admin/layout/AdminLayout";
import AdminDashboard from "./admin/pages/AdminDashboard";
import AdminHistory from "./admin/pages/AdminHistory";
import AdminResults from "./admin/pages/AdminResults";
import AdminPanel from "./admin/pages/AdminPanel";
import AdminUsers from "./admin/pages/AdminUsers";
import AdminUserDetail from "./admin/pages/AdminUserDetail";

import api from "./api/api";
import "./App.css";
import Auth from "./components/Auth";

const POLL_INTERVAL = 1500;
const VAPT_ORIGIN   = "http://localhost:5173";
const STATUS_PROCESSING = new Set(["pending", "queued", "processing", "uploaded", "running", "scanning", "uploading"]);

export const SCAN_PHASES = [
  { key: "uploading",   label: "Uploading File",         icon: "📤", pct: 10 },
  { key: "decompiling", label: "Decompiling APK",        icon: "🔓", pct: 30 },
  { key: "extracting",  label: "Extracting Source Code", icon: "📂", pct: 50 },
  { key: "analyzing",   label: "Analyzing Patterns",     icon: "🔍", pct: 70 },
  { key: "scoring",     label: "Computing Risk Score",   icon: "⚖️",  pct: 88 },
  { key: "done",        label: "Scan Complete",          icon: "✅", pct: 100 },
];

// Check if running inside an iframe (MobileBridge)
const isInsideIframe = window.parent !== window;

function App() {
  // ── If inside iframe, always wait for postMessage — never trust localStorage
  // ── If standalone (direct browser), initialize from localStorage
  const [token, setToken] = useState(() => {
    if (isInsideIframe) return null; // always wait for postMessage
    return localStorage.getItem("mobile_token");
  });
  const [user, setUser] = useState(() => {
    if (isInsideIframe) return null; // always wait for postMessage
    try { return JSON.parse(localStorage.getItem("mobile_user") || "null"); }
    catch { return null; }
  });

  // ── Receive VAPT_TOKEN from MobileBridge via postMessage ───────────────────
  useEffect(() => {
    let pingInterval = null;
    if (isInsideIframe) {
      // Clear stale localStorage so old role never bleeds through
      localStorage.removeItem("mobile_token");
      localStorage.removeItem("mobile_user");

      window.parent.postMessage({ type: "MOBILE_READY" }, VAPT_ORIGIN);
      pingInterval = setInterval(() => {
        if (!localStorage.getItem("mobile_token")) {
          window.parent.postMessage({ type: "MOBILE_READY" }, VAPT_ORIGIN);
        } else {
          clearInterval(pingInterval);
        }
      }, 500);
    }

    const handleMessage = (event) => {
      if (event.origin !== VAPT_ORIGIN) return;
      if (event.data?.type !== "VAPT_TOKEN") return;

      const { token: receivedToken, user: receivedUser } = event.data;
      if (!receivedToken) return;

      const mobileUser = receivedUser || { role: "user" };

      localStorage.setItem("mobile_token", receivedToken);
      localStorage.setItem("mobile_user",  JSON.stringify(mobileUser));

      setToken(receivedToken);
      setUser(mobileUser);
    };

    window.addEventListener("message", handleMessage);
    return () => {
      window.removeEventListener("message", handleMessage);
      clearInterval(pingInterval);
    };
  }, []);

  // ── Global Scan State ──────────────────────────────────────────────────────
  const [scanState, setScanState] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('scan_state') || 'null');
      if (saved && saved.scanning && saved.scanId) return saved;
    } catch(e) {}
    return { scanId: null, scanning: false, uploading: false, currentPhase: 0, scanFileName: "", uploadProgress: 0 };
  });

  useEffect(() => {
    if (scanState.scanning) {
      localStorage.setItem('scan_state', JSON.stringify(scanState));
    } else {
      localStorage.removeItem('scan_state');
    }
  }, [scanState]);

  const pollRef       = useRef(null);
  const phaseTimerRef = useRef(null);
  const navigateFnRef = useRef(null);
  const locationRef   = useRef(null);

  useEffect(() => {
    return () => {
      clearInterval(pollRef.current);
      clearTimeout(phaseTimerRef.current);
    };
  }, []);

  const stopScanTimers = useCallback(() => {
    clearInterval(pollRef.current);
    clearTimeout(phaseTimerRef.current);
  }, []);

  const cancelScan = useCallback(() => {
    stopScanTimers();
    setScanState({
      scanId: null, scanning: false, uploading: false,
      currentPhase: 0, scanFileName: "", uploadProgress: 0,
    });
  }, [stopScanTimers]);

  const animatePhases = useCallback((startPhase = 1) => {
    let phase = startPhase;
    const advance = () => {
      setScanState(prev => {
        if (!prev.scanning) return prev;
        return { ...prev, currentPhase: phase };
      });
      phase++;
      if (phase < SCAN_PHASES.length - 1) {
        const delay = 8000 + Math.random() * 7000;
        phaseTimerRef.current = setTimeout(advance, delay);
      }
    };
    phaseTimerRef.current = setTimeout(advance, 3000);
  }, []);

  const startPolling = useCallback((id, isAdmin) => {
    clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const res    = await api.get(`/scan/${id}`);
        const record = res?.data?.record || res?.data?.data || res?.data;
        if (!record?.status) return;

        if (!STATUS_PROCESSING.has((record.status || "").toLowerCase())) {
          clearInterval(pollRef.current);
          clearTimeout(phaseTimerRef.current);
          setScanState(prev => ({ ...prev, currentPhase: 5 }));

          setTimeout(() => {
            const currentPath = locationRef.current?.pathname || "";
            const isStillOnUpload =
              currentPath === "/upload" ||
              currentPath === "/dashboard" ||
              currentPath === (isAdmin ? "/admin/dashboard" : "/dashboard");

            if (isStillOnUpload) {
              const route = isAdmin ? "/admin/history" : "/history";
              navigateFnRef.current?.(route, { state: { openScanId: id } });
            }
            setTimeout(cancelScan, 500);
          }, 800);
        }
      } catch (e) {
        console.error("Poll error:", e);
      }
    }, POLL_INTERVAL);
  }, [cancelScan]);

  const beginScanUI = useCallback((id, fileName) => {
    const isAdmin = user?.role === "admin";
    const saved = (() => { try { return JSON.parse(localStorage.getItem('scan_state') || 'null'); } catch(e) { return null; } })();
    const resumePhase = (saved && saved.scanId === id && saved.currentPhase > 1) ? saved.currentPhase : 1;
    setScanState({
      scanId: id, scanning: true, uploading: false,
      currentPhase: resumePhase, scanFileName: fileName, uploadProgress: 0,
    });
    animatePhases(resumePhase);
    startPolling(id, isAdmin);
  }, [animatePhases, startPolling, user]);

  const setScanUploading      = useCallback((val) => setScanState(prev => ({ ...prev, uploading: val })), []);
  const setScanUploadProgress = useCallback((val) => setScanState(prev => ({ ...prev, uploadProgress: val })), []);

  const scanProps = { scanState, beginScanUI, cancelScan, setScanUploading, setScanUploadProgress, navigateFnRef };

  const isLoggedIn = !!token;
  const isAdmin    = user?.role === "admin";

  // ── Not logged in — waiting for postMessage ────────────────────────────────
 if (!isLoggedIn) {
    const handleLoginSuccess = (token, user) => {
      localStorage.setItem("mobile_token", token);
      localStorage.setItem("mobile_user", JSON.stringify(user));
      setToken(token);
      setUser(user);
    };
    return (
      <Router>
        <Auth onLoginSuccess={handleLoginSuccess} />
      </Router>
    );
  }
  // ── Authenticated — render routes based on role ────────────────────────────
  return (
    <Router>
      <LocationTracker locationRef={locationRef} navigateFnRef={navigateFnRef} />
      <Routes>
        <Route
          path="/"
          element={isAdmin ? <Navigate to="/admin/dashboard" replace /> : <Navigate to="/dashboard" replace />}
        />

        {/* User Routes */}
        <Route path="/dashboard" element={<Dashboard user={user} onLogout={() => {}} scanProps={scanProps} />} />
        <Route path="/upload"    element={<Dashboard user={user} onLogout={() => {}} scanProps={scanProps} />} />
        <Route path="/history"   element={<Dashboard user={user} onLogout={() => {}} scanProps={scanProps} />} />
        <Route path="/results"   element={<Results user={user} onLogout={() => {}} />} />
        <Route path="/results/:id" element={<Results user={user} onLogout={() => {}} />} />

        {/* Admin Routes */}
        <Route
          path="/admin"
          element={isAdmin
            ? <AdminLayout user={user} onLogout={() => {}} scanProps={scanProps} />
            : <Navigate to="/dashboard" replace />}
        >
          <Route index            element={<Navigate to="dashboard" replace />} />
          <Route path="dashboard" element={<AdminDashboard />} />
          <Route path="history"   element={<AdminHistory />} />
          <Route path="results"   element={<AdminResults />} />
          <Route path="panel"     element={<AdminPanel />} />
          <Route path="users"     element={<AdminUsers />} />
          <Route path="users/:id" element={<AdminUserDetail />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Router>
  );
}

function LocationTracker({ locationRef, navigateFnRef }) {
  const location = useLocation();
  const navigate = useNavigate();
  useEffect(() => {
    locationRef.current   = location;
    navigateFnRef.current = navigate;
  }, [location, navigate, locationRef, navigateFnRef]);
  return null;
}

export default App;
