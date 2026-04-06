import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { forgotPassword } from '../api/api';
import '../styles/Auth.css';

export default function ForgotPassword() {
  const navigate = useNavigate();
  const [email, setEmail]     = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState('');
  const [success, setSuccess] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      await forgotPassword({ email });
      setSuccess(true);
    } catch (err) {
      setError(err.response?.data?.message || 'Something went wrong. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-container">
      <div className="auth-card">
        <h1 className="auth-title">🔐 Vulnerability Scanner</h1>
        <h2 className="auth-subtitle">Reset Password</h2>

        {!success ? (
          <>
            <p style={{ color: '#8899bb', fontSize: 14, marginBottom: 20, textAlign: 'center' }}>
              Enter your email and we'll send you a temporary password.
            </p>

            {error && <div className="auth-error">⚠️ {error}</div>}

            <form onSubmit={handleSubmit} className="auth-form">
              <div className="form-group">
                <label className="form-label form-label-required">Email Address</label>
                <div className="form-input-wrapper">
                  <span className="form-input-icon">📧</span>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                    className="form-input"
                    placeholder="Enter your email address"
                  />
                </div>
              </div>

              <button type="submit" disabled={loading} className="auth-button">
                {loading ? '⏳ Sending...' : '→ Send Temporary Password'}
              </button>

              <button
                type="button"
                onClick={() => navigate('/auth')}
                className="forgot-password-link"
              >
                ← Back to Login
              </button>
            </form>
          </>
        ) : (
          <div style={{ textAlign: 'center' }}>
            <div style={{ fontSize: 48, marginBottom: 12 }}>📧</div>
            <p style={{ color: '#30d158', fontWeight: 600, marginBottom: 8 }}>
              Email sent successfully!
            </p>
            <p style={{ color: '#8899bb', fontSize: 13, marginBottom: 24 }}>
              A temporary password has been sent to <strong style={{ color: '#e8f0fe' }}>{email}</strong>.
              Please check your inbox and log in with the temporary password.
            </p>
            <p style={{ color: '#ff6b35', fontSize: 12, marginBottom: 24 }}>
              ⚠️ Change your password immediately after logging in.
            </p>
            <button className="auth-button" onClick={() => navigate('/auth')}>
              → Go to Login
            </button>
          </div>
        )}
      </div>
    </div>
  );
}