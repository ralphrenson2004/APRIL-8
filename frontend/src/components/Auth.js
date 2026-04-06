import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { loginUser, registerUser } from '../api/api';
import '../styles/Auth.css';

function Auth(props) {
  const navigate = useNavigate();
  const [isLogin, setIsLogin] = useState(true);
  const [formData, setFormData] = useState({
    name: '',
    email: '',
    password: '',
    password_confirmation: '',
  });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const handleChange = (e) => {
    setFormData({ ...formData, [e.target.name]: e.target.value });
    setError('');
  };

  const resetForm = () => {
    setError('');
    setShowPassword(false);
    setShowConfirmPassword(false);
    setFormData({ name: '', email: '', password: '', password_confirmation: '' });
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      if (isLogin) {
        const response = await loginUser({
          email: formData.email,
          password: formData.password,
        });
        props.onLoginSuccess(response.data.token, response.data.user);
      } else {
        if (formData.password !== formData.password_confirmation) {
          setError('Passwords do not match');
          setLoading(false);
          return;
        }
        const response = await registerUser(formData);
        props.onLoginSuccess(response.data.token, response.data.user);
      }
    } catch (err) {
      setError(err.response?.data?.message || err.message || 'Authentication failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const getPasswordStrength = (password) => {
    if (password.length < 6) return null;
    if (password.length < 8) return 'weak';
    if (password.length < 12 || !/(?=.*[a-z])(?=.*[A-Z])(?=.*\d)/.test(password)) return 'medium';
    return 'strong';
  };

  const passwordStrength = !isLogin ? getPasswordStrength(formData.password) : null;

  const EyeIcon = ({ visible }) => (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      {visible ? (
        <>
          <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
          <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
          <line x1="1" y1="1" x2="23" y2="23"/>
        </>
      ) : (
        <>
          <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
          <circle cx="12" cy="12" r="3"/>
        </>
      )}
    </svg>
  );

  return (
    <div className="auth-container">
      <div className="auth-card">
        <h1 className="auth-title">🔐 Vulnerability Scanner</h1>

        <div className="auth-toggle">
          <button
            type="button"
            className={`toggle-btn ${isLogin ? 'active' : ''}`}
            onClick={() => {
              if (!isLogin) {
                setIsLogin(true);
                resetForm();
              }
            }}
          >
            Login
          </button>
          <button
            type="button"
            className={`toggle-btn ${!isLogin ? 'active' : ''}`}
            onClick={() => {
              if (isLogin) {
                setIsLogin(false);
                resetForm();
              }
            }}
          >
            Register
          </button>
          <div className={`toggle-slider ${!isLogin ? 'right' : 'left'}`}></div>
        </div>

        <h2 className="auth-subtitle">{isLogin ? 'Welcome Back' : 'Create Your Account'}</h2>

        {error && <div className="auth-error">⚠️ {error}</div>}

        <form onSubmit={handleSubmit} className="auth-form">
          {!isLogin && (
            <div className="form-group">
              <label className="form-label form-label-required">Full Name</label>
              <div className="form-input-wrapper">
                <span className="form-input-icon">👤</span>
                <input type="text" name="name" value={formData.name} onChange={handleChange}
                  required className="form-input" placeholder="Enter your full name" />
              </div>
            </div>
          )}

          <div className="form-group">
            <label className="form-label form-label-required">Email Address</label>
            <div className="form-input-wrapper">
              <span className="form-input-icon">📧</span>
              <input type="email" name="email" value={formData.email} onChange={handleChange}
                required className="form-input" placeholder="Enter your email address" />
            </div>
            {!isLogin && (
              <p className="form-helper-text email-note">
                💡 Use a real email address — you'll need it to recover your password if you forget it.
              </p>
            )}
          </div>

          <div className="form-group">
            <label className="form-label form-label-required">Password</label>
            <div className="form-input-wrapper">
              <span className="form-input-icon">🔒</span>
              <input
                type={showPassword ? 'text' : 'password'}
                name="password"
                value={formData.password}
                onChange={handleChange}
                required
                minLength="8"
                className="form-input form-input--has-eye"
                placeholder={isLogin ? 'Enter your password' : 'Create a strong password'}
              />
              <button
                type="button"
                className="eye-toggle"
                onClick={() => setShowPassword(!showPassword)}
                tabIndex={-1}
              >
                <EyeIcon visible={showPassword} />
              </button>
            </div>
            {!isLogin && passwordStrength && (
              <>
                <div className="password-strength-bar">
                  <div className={`password-strength-fill strength-${passwordStrength}`}></div>
                </div>
                <p className="form-helper-text">
                  {passwordStrength === 'weak' && '⚠️ Weak - Add more characters'}
                  {passwordStrength === 'medium' && '⚡ Medium - Add uppercase, numbers'}
                  {passwordStrength === 'strong' && '✅ Strong password'}
                </p>
              </>
            )}
          </div>

          {!isLogin && (
            <div className="form-group">
              <label className="form-label form-label-required">Confirm Password</label>
              <div className="form-input-wrapper">
                <span className="form-input-icon">🔐</span>
                <input
                  type={showConfirmPassword ? 'text' : 'password'}
                  name="password_confirmation"
                  value={formData.password_confirmation}
                  onChange={handleChange}
                  required
                  className="form-input form-input--has-eye"
                  placeholder="Re-enter your password"
                />
                <button
                  type="button"
                  className="eye-toggle"
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                  tabIndex={-1}
                >
                  <EyeIcon visible={showConfirmPassword} />
                </button>
              </div>
              {formData.password_confirmation && (
                <p className={`form-helper-text ${formData.password === formData.password_confirmation ? 'success' : 'error'}`}>
                  {formData.password === formData.password_confirmation ? '✅ Passwords match' : '❌ Passwords do not match'}
                </p>
              )}
            </div>
          )}

          <button type="submit" disabled={loading} className="auth-button">
            {loading ? '⏳ Please wait...' : isLogin ? '→ Sign In' : '→ Create Account'}
          </button>

          {isLogin && (
            <button
              type="button"
              onClick={() => navigate('/forgot-password')}
              className="forgot-password-link"
            >
              Forgot Password?
            </button>
          )}
        </form>
      </div>
    </div>
  );
}

export default Auth;