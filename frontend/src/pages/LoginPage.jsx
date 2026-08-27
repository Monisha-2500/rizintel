import React, { useState, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import {
  Shield, Lock, Mail, ArrowRight, AlertCircle,
  Loader2, CheckCircle2, UserCheck, KeyRound
} from 'lucide-react';
import {
  login,
  isAuthenticated,
  fetchDemoUsers
} from '../services/findingsService';

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('analyst@rizintel.demo');
  const [password, setPassword] = useState('Analyst2026!');
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [demoUsers, setDemoUsers] = useState([]);

  // Redirect destination after successful login
  const from = location.state?.from?.pathname || '/';

  useEffect(() => {
    if (isAuthenticated()) {
      navigate(from, { replace: true });
    }
    fetchDemoUsers().then(users => {
      if (users && users.length) setDemoUsers(users);
    });
  }, [navigate, from]);

  const handleLogin = async (e) => {
    if (e) e.preventDefault();
    if (!email.trim() || !password) {
      setErrorMessage('Please enter both email and password.');
      return;
    }

    setLoading(true);
    setErrorMessage('');

    try {
      await login(email, password);
      navigate(from, { replace: true });
    } catch (err) {
      setErrorMessage(err.message || 'Invalid email or password. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleSelectDemoAccount = (demo) => {
    setEmail(demo.email);
    const defaultPasswords = {
      'viewer@rizintel.demo': 'Viewer2026!',
      'analyst@rizintel.demo': 'Analyst2026!',
      'lead@rizintel.demo': 'Lead2026!',
      'admin@rizintel.demo': 'Admin2026!',
    };
    setPassword(defaultPasswords[demo.email] || 'Analyst2026!');
    setErrorMessage('');
  };

  return (
    <div className="login-portal-wrapper">
      <div className="login-portal-card fade-in">
        {/* Brand Header */}
        <div className="login-header-group">
          <div className="login-brand-logo-box">
            <Shield size={32} color="white" />
          </div>
          <h1 className="login-brand-title">RizIntel</h1>
          <p className="login-brand-subtitle">Resolve with Intelligence.</p>
        </div>

        {/* Error Alert */}
        {errorMessage && (
          <div className="login-error-banner fade-in" role="alert">
            <AlertCircle size={16} color="#EF4444" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Login Form */}
        <form onSubmit={handleLogin} className="login-form">
          <div className="login-field-group">
            <label className="login-label" htmlFor="email-input">
              Work Email
            </label>
            <div className="login-input-wrapper">
              <Mail size={16} className="login-input-icon" />
              <input
                id="email-input"
                type="email"
                className="login-input-field"
                placeholder="analyst@rizintel.demo"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                disabled={loading}
                required
                autoComplete="email"
              />
            </div>
          </div>

          <div className="login-field-group">
            <label className="login-label" htmlFor="password-input">
              Password
            </label>
            <div className="login-input-wrapper">
              <KeyRound size={16} className="login-input-icon" />
              <input
                id="password-input"
                type="password"
                className="login-input-field"
                placeholder="••••••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={loading}
                required
                autoComplete="current-password"
              />
            </div>
          </div>

          <button
            type="submit"
            id="btn-login-submit"
            className="login-submit-btn"
            disabled={loading}
          >
            {loading ? (
              <>
                <Loader2 size={16} className="spin" />
                <span>Verifying Credentials…</span>
              </>
            ) : (
              <>
                <span>Sign In to Console</span>
                <ArrowRight size={16} />
              </>
            )}
          </button>
        </form>

        {/* Demo Fast-Fill Selector */}
        <div className="login-demo-helper-section">
          <div className="demo-helper-divider">
            <span>Demo Quick-Fill Accounts</span>
          </div>
          <div className="demo-users-chips-grid">
            {demoUsers.map((u) => {
              const isSelected = email.toLowerCase() === u.email.toLowerCase();
              const badgeClass =
                u.role === 'VIEWER' ? 'viewer' :
                u.role === 'SECURITY_LEAD' ? 'lead' :
                u.role === 'ADMIN' ? 'admin' : 'analyst';

              return (
                <button
                  key={u.email}
                  type="button"
                  className={`demo-user-chip ${badgeClass}${isSelected ? ' active' : ''}`}
                  onClick={() => handleSelectDemoAccount(u)}
                  title={`Click to fill ${u.display_name} (${u.role}) credentials`}
                >
                  <span className="demo-chip-role">{u.role.replace('_', ' ')}</span>
                  <span className="demo-chip-name">{u.display_name}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Footer Security Notice */}
        <div className="login-footer-security">
          <Lock size={12} />
          <span>Protected by HMAC-SHA256 Signed JWT & Least-Privilege RBAC</span>
        </div>
      </div>
    </div>
  );
}
