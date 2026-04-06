import React, { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { loginUser } from "../api/api"; // ✅ FIX #1: was `login`, correct export is `loginUser`
import "../styles/Login.css";

// ⚠️ NOTE: This file is currently DEAD CODE — it's not routed in App.js.
// App.js uses Auth.js for /auth route. Login.js is kept here for reference only.
// If you add a /login route, wire it to pass `onLoginSuccess` as a prop.

function Login({ onLoginSuccess }) {
  const [formData, setFormData] = useState({ email: "", password: "" });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  const handleChange = (e) => {
    setFormData((p) => ({ ...p, [e.target.name]: e.target.value }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      const res = await loginUser(formData); // ✅ FIX #1: correct function name

      const token =
        res?.data?.token ||
        res?.data?.access_token ||
        res?.data?.data?.token ||
        res?.data?.data?.access_token ||
        null;

      const user =
        res?.data?.user ||
        res?.data?.data?.user ||
        null;

      if (!token) {
        setError("Login succeeded but no token was returned by the backend.");
        setLoading(false);
        return;
      }

      // ✅ FIX #2: Use auth_token / auth_user to match what App.js reads
      // ✅ FIX #3: Call onLoginSuccess so App.js session guard is properly set
      if (typeof onLoginSuccess === "function") {
        onLoginSuccess(token, user);
      } else {
        // Fallback if used standalone (not recommended)
        localStorage.setItem("auth_token", token);
        localStorage.setItem("auth_user", JSON.stringify(user));
        const role = user?.role || null;
        navigate(String(role).toLowerCase() === "admin" ? "/admin/dashboard" : "/dashboard");
      }
    } catch (err) {
      setError(err?.response?.data?.message || "Login failed. Please check your credentials.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-container">
      <div className="auth-card slide-in-right">
        <h1 className="auth-title">🔐 Vulnerability Scanner</h1>
        <h2 className="auth-subtitle">Welcome Back</h2>

        {error && <div className="auth-error">⚠️ {error}</div>}

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label className="form-label form-label-required">Email Address</label>
            <div className="form-input-wrapper">
              <span className="form-input-icon">📧</span>
              <input
                type="email"
                name="email"
                value={formData.email}
                onChange={handleChange}
                required
                className="form-input"
                placeholder="Enter your email address"
                autoComplete="email"
              />
            </div>
          </div>

          <div className="form-group">
            <label className="form-label form-label-required">Password</label>
            <div className="form-input-wrapper">
              <span className="form-input-icon">🔒</span>
              <input
                type="password"
                name="password"
                value={formData.password}
                onChange={handleChange}
                required
                className="form-input"
                placeholder="Enter your password"
                autoComplete="current-password"
              />
            </div>
          </div>

          <button type="submit" disabled={loading} className="auth-button">
            {loading ? "⏳ Signing In..." : "→ Sign In"}
          </button>
        </form>

        <p className="auth-link-text">
          Don't have an account?{" "}
          <Link to="/register" className="auth-link">
            Create Account
          </Link>
        </p>
      </div>
    </div>
  );
}

export default Login;