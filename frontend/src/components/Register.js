import React, { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { registerUser } from "../api/api"; // ✅ FIX #1: was `register`, correct export is `registerUser`
import "../styles/Register.css";

// ⚠️ NOTE: This file is currently DEAD CODE — it's not routed in App.js.
// App.js uses Auth.js for /auth route. Register.js is kept here for reference only.
// If you add a /register route, wire it to pass `onLoginSuccess` as a prop.

function Register({ onLoginSuccess }) {
  const [formData, setFormData] = useState({
    name: "",
    email: "",
    password: "",
    password_confirmation: "",
  });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  const handleChange = (e) => {
    setFormData({ ...formData, [e.target.name]: e.target.value });
  };

  const getPasswordStrength = (password) => {
    if (password.length < 6) return null;
    if (password.length < 8) return "weak";
    if (password.length < 12 || !/(?=.*[a-z])(?=.*[A-Z])(?=.*\d)/.test(password)) return "medium";
    return "strong";
  };

  const passwordStrength = getPasswordStrength(formData.password);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    if (formData.password !== formData.password_confirmation) {
      setError("Passwords do not match");
      return;
    }

    if (formData.password.length < 8) {
      setError("Password must be at least 8 characters long");
      return;
    }

    setLoading(true);

    try {
      const response = await registerUser(formData); // ✅ FIX #1: correct function name

      const token =
        response?.data?.token ||
        response?.data?.access_token ||
        null;

      const user =
        response?.data?.user ||
        null;

      // ✅ FIX #2 & #3: Call onLoginSuccess to set session properly (like Auth.js does)
      // This sets auth_token / auth_user keys AND triggers App.js session guard
      if (typeof onLoginSuccess === "function") {
        onLoginSuccess(token, user);
      } else {
        // Fallback if used standalone (not recommended — session guard won't be set)
        localStorage.setItem("auth_token", token);           // ✅ FIX #2: was "token"
        localStorage.setItem("auth_user", JSON.stringify(user)); // ✅ FIX #2: was "user"
        navigate("/dashboard");
      }
    } catch (err) {
      setError(err.response?.data?.message || "Registration failed. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-container">
      <div className="auth-card slide-in-left">
        <h1 className="auth-title">🔐 Vulnerability Scanner</h1>
        <h2 className="auth-subtitle">Create Your Account</h2>

        {error && <div className="auth-error">⚠️ {error}</div>}

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label className="form-label form-label-required">Full Name</label>
            <div className="form-input-wrapper">
              <span className="form-input-icon">👤</span>
              <input
                type="text"
                name="name"
                value={formData.name}
                onChange={handleChange}
                required
                className="form-input"
                placeholder="Enter your full name"
                autoComplete="name"
              />
            </div>
          </div>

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
                minLength="8"
                className="form-input"
                placeholder="Create a strong password"
                autoComplete="new-password"
              />
            </div>
            {passwordStrength && (
              <div className="password-strength-bar">
                <div className={`password-strength-fill strength-${passwordStrength}`} />
              </div>
            )}
            <p className="form-helper-text">
              {passwordStrength === "weak"   && "⚠️ Weak - Add more characters"}
              {passwordStrength === "medium" && "⚡ Medium - Add uppercase, numbers"}
              {passwordStrength === "strong" && "✅ Strong password"}
            </p>
          </div>

          <div className="form-group">
            <label className="form-label form-label-required">Confirm Password</label>
            <div className="form-input-wrapper">
              <span className="form-input-icon">🔐</span>
              <input
                type="password"
                name="password_confirmation"
                value={formData.password_confirmation}
                onChange={handleChange}
                required
                className="form-input"
                placeholder="Re-enter your password"
                autoComplete="new-password"
              />
            </div>
            {formData.password_confirmation && (
              <p className={`form-helper-text ${formData.password === formData.password_confirmation ? "success" : "error"}`}>
                {formData.password === formData.password_confirmation
                  ? "✅ Passwords match"
                  : "❌ Passwords do not match"}
              </p>
            )}
          </div>

          <button type="submit" disabled={loading} className="auth-button">
            {loading ? "⏳ Creating Account..." : "→ Create Account"}
          </button>
        </form>

        <p className="auth-link-text">
          Already have an account?{" "}
          <Link to="/auth" className="auth-link">
            Sign In
          </Link>
        </p>
      </div>
    </div>
  );
}

export default Register;