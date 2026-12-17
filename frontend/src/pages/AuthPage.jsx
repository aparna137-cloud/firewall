import React, { useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../api/client';
import {
  initFirebaseWeb,
  signInWithFirebaseEmail,
  signInWithFirebaseGoogle,
  signUpWithFirebaseEmail,
} from '../api/firebaseClient';
import { useAuth } from '../context/AuthContext';

function EyeIcon({ open }) {
  if (open) {
    return (
      <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M3 3l18 18M10.584 10.587a2 2 0 002.828 2.83M9.363 5.365A9.466 9.466 0 0112 5c4.478 0 8.268 2.943 9.543 7a9.97 9.97 0 01-1.563 3.029m-5.858 3.608A9.5 9.5 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 012.228-3.68" />
      </svg>
    );
  }
  return (
    <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export function AuthPage() {
  const { setSession } = useAuth();
  const [tab, setTab] = useState('login'); // login | register | forgot
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('Acme Security');
  const [plan, setPlan] = useState('cloud');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [fbReady, setFbReady] = useState(false);
  const [fbProjectId, setFbProjectId] = useState('');

  useEffect(() => {
    initFirebaseWeb()
      .then((fb) => {
        setFbReady(Boolean(fb.configured));
        setFbProjectId(fb.projectId || '');
      })
      .catch(() => {});
  }, []);

  const passwordChecks = useMemo(() => {
    const val = tab === 'forgot' ? newPassword : password;
    return [
      { label: 'At least 8 characters', ok: val.length >= 8 },
      { label: 'Uppercase letter', ok: /[A-Z]/.test(val) },
      { label: 'Lowercase letter', ok: /[a-z]/.test(val) },
      { label: 'Number (0-9)', ok: /[0-9]/.test(val) },
      { label: 'Special character', ok: /[^A-Za-z0-9]/.test(val) },
    ];
  }, [password, newPassword, tab]);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    if (!email.trim() || !password) {
      setError('Please enter both your email address and password.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest('/api/auth/login', {
        method: 'POST',
        body: { email: email.trim(), password },
      });
      setSession(res.access_token, res.user, res.firebase_custom_token);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleFirebaseGoogleLogin = async () => {
    setError('');
    setNotice('');
    setSubmitting(true);
    try {
      const { idToken } = await signInWithFirebaseGoogle();
      const res = await apiRequest('/api/firebase/auth/session', {
        method: 'POST',
        body: { id_token: idToken, organization_name: orgName.trim() || undefined },
      });
      setSession(res.access_token, res.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleFirebaseEmailAuth = async (isSignUp = false) => {
    setError('');
    setNotice('');
    if (!email.trim() || !password) {
      setError('Please enter both your email address and password for Firebase Auth.');
      return;
    }
    setSubmitting(true);
    try {
      const { idToken } = isSignUp
        ? await signUpWithFirebaseEmail(email.trim(), password)
        : await signInWithFirebaseEmail(email.trim(), password);
      const res = await apiRequest('/api/firebase/auth/session', {
        method: 'POST',
        body: {
          id_token: idToken,
          full_name: fullName.trim() || undefined,
          organization_name: orgName.trim() || undefined,
        },
      });
      setSession(res.access_token, res.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    if (passwordChecks.some((c) => !c.ok)) {
      setError('Please satisfy all password complexity checks before creating your account.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest('/api/auth/register', {
        method: 'POST',
        body: {
          full_name: fullName.trim(),
          email: email.trim(),
          password,
          organization_name: orgName.trim(),
          deployment_plan: plan,
          seed_demo_data: false,
        },
      });
      setSession(res.access_token, res.user, res.firebase_custom_token);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleRequestReset = async () => {
    setError('');
    setNotice('');
    if (!email.trim()) {
      setError('Enter your account email first to request a reset token.');
      return;
    }
    try {
      const res = await apiRequest('/api/auth/forgot-password', {
        method: 'POST',
        body: { email: email.trim() },
      });
      if (res.dev_reset_token) {
        setResetToken(res.dev_reset_token);
        setNotice(`Reset token generated (local/self-hosted mode): ${res.dev_reset_token}`);
      } else {
        setNotice(res.message);
      }
    } catch (err) {
      setError(err.message);
    }
  };

  const handleResetPassword = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setSubmitting(true);
    try {
      const res = await apiRequest('/api/auth/reset-password', {
        method: 'POST',
        body: { email: email.trim(), reset_token: resetToken.trim(), new_password: newPassword },
      });
      setNotice(res.message);
      setTab('login');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="grid w-full max-w-4xl overflow-hidden rounded-3xl border border-[#EED5BE] bg-[#FFFDF9] shadow-[0_24px_60px_-15px_rgba(130,68,38,0.18)] lg:grid-cols-5">
        {/* Warm Editorial Brand Panel */}
        <div className="relative flex flex-col justify-between bg-gradient-to-br from-[#FFD3AC] via-[#FFB5AB] to-[#E39A7B] p-8 text-[#2D1E18] lg:col-span-2">
          <div>
            <div className="inline-flex items-center gap-2.5 rounded-2xl bg-[#FFFDF9]/85 px-3.5 py-2 shadow-sm backdrop-blur-sm">
              <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-[#2D1E18] text-xs font-bold text-[#FFD3AC]">
                SW
              </div>
              <div>
                <p className="text-xs font-extrabold tracking-tight text-[#2D1E18]">SentinelWAF</p>
                <p className="text-[10px] font-medium text-[#6E5045]">Intelligent Firewall</p>
              </div>
            </div>

            <h1 className="mt-7 text-2xl font-extrabold leading-tight tracking-tight text-[#2D1E18]">
              Secure Remote Internet Access
            </h1>
            <p className="mt-2.5 text-xs leading-relaxed text-[#4A3229]">
              Unified firewall management, real-time WAF inspection, LAN device discovery, and phishing URL defense in one clean workspace.
            </p>
          </div>

          <div className="mt-8 space-y-2.5 text-xs">
            {[
              ['Active WAF & ML Shield', 'OWASP CRS signatures + IsolationForest anomaly checks'],
              ['LAN & Host Visibility', 'Real Windows SendARP discovery & Firewall telemetry'],
              ['URL & Phishing Defense', 'Lookalike detection, category rules & download safety'],
              ['RBAC & Hybrid Sync', 'Role-based controls & optional Firebase UID/Firestore sync'],
            ].map(([title, sub]) => (
              <div key={title} className="rounded-xl border border-[#FFFDF9]/60 bg-[#FFFDF9]/55 px-3.5 py-2.5 backdrop-blur-sm">
                <p className="font-bold text-[#2D1E18]">{title}</p>
                <p className="text-[11px] text-[#5C4339]">{sub}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Auth Form Panel */}
        <div className="p-8 lg:col-span-3">
          <div className="mb-6">
            <h2 className="text-xl font-bold text-[#2D1E18]">
              {tab === 'login' ? 'Welcome back' : tab === 'register' ? 'Create organization account' : 'Reset password'}
            </h2>
            <p className="mt-1 text-xs text-[#7C5C4E]">
              {tab === 'login'
                ? 'Sign in with your SentinelWAF credentials (Firebase UID sync configurable in Settings).'
                : tab === 'register'
                ? 'Set up your isolated security workspace and firewall console.'
                : 'Generate a recovery token to reset your password.'}
            </p>
          </div>

          <div className="mb-6 grid grid-cols-3 gap-1.5 rounded-2xl border border-[#EED5BE] bg-[#FAF0E6] p-1 text-xs font-semibold">
            {[
              ['login', 'Sign In'],
              ['register', 'Register'],
              ['forgot', 'Reset'],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setTab(id);
                  setError('');
                  setNotice('');
                  setShowPassword(false);
                }}
                className={`rounded-xl py-2 transition ${
                  tab === id
                    ? 'bg-[#E39A7B] text-[#2D1E18] shadow-sm'
                    : 'text-[#6E5045] hover:bg-[#FFD3AC]/35 hover:text-[#2D1E18]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {error && (
            <div className="mb-4 rounded-xl border border-[#E06D60] bg-[#FFB5AB]/25 px-3.5 py-2.5 text-xs font-medium text-[#7A1E17]">
              {error}
            </div>
          )}
          {notice && (
            <div className="mb-4 rounded-xl border border-[#DBB06B] bg-[#FFD3AC]/30 px-3.5 py-2.5 text-xs font-medium text-[#5C3D0E]">
              {notice}
            </div>
          )}

          {tab === 'login' && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[#5C4339]">Email Address</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@company.com"
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2.5 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9] focus:ring-2 focus:ring-[#FFD3AC]/70 transition"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[#5C4339]">Password</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                    className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2.5 pr-10 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9] focus:ring-2 focus:ring-[#FFD3AC]/70 transition"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[#7C5C4E] hover:text-[#2D1E18]"
                  >
                    <EyeIcon open={showPassword} />
                  </button>
                </div>
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-xl bg-[#E39A7B] py-2.5 text-sm font-bold text-[#2D1E18] shadow-sm hover:bg-[#d78665] disabled:opacity-60 transition cursor-pointer"
              >
                {submitting ? 'Signing in...' : 'Sign In to Firewall Console'}
              </button>

              {fbReady ? (
                <div className="pt-2 space-y-2 border-t border-[#EED5BE]">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={handleFirebaseGoogleLogin}
                    className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] py-2 text-xs font-bold text-[#2D1E18] hover:bg-[#FFD3AC]/60 disabled:opacity-60 transition cursor-pointer"
                  >
                    Continue with Google (Firebase Auth)
                  </button>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => handleFirebaseEmailAuth(false)}
                    className="w-full rounded-xl border border-[#DBB06B] bg-[#FFF6E5] py-2 text-xs font-semibold text-[#5C3D0E] hover:bg-[#DBB06B]/25 disabled:opacity-60 transition cursor-pointer"
                  >
                    Sign In with Firebase Email/Password
                  </button>
                </div>
              ) : (
                <p className="pt-1 text-[11px] text-[#8B6A5C] text-center">
                  Backend Firebase sync is auto-connected{fbProjectId ? ` (${fbProjectId})` : ''}. Add Web API Key &amp; App ID in <code className="font-mono">.env</code> to also enable browser Google/Firebase Sign-In.
                </p>
              )}
            </form>
          )}

          {tab === 'register' && (
            <form onSubmit={handleRegister} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Jane Doe"
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9] focus:ring-2 focus:ring-[#FFD3AC]/70"
                />
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Organization</label>
                  <input
                    type="text"
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Deployment</label>
                  <select
                    value={plan}
                    onChange={(e) => setPlan(e.target.value)}
                    className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                  >
                    <option value="cloud">Cloud</option>
                    <option value="self-hosted">Self-Hosted</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Email Address</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Password</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 pr-10 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[#7C5C4E] hover:text-[#2D1E18]"
                  >
                    <EyeIcon open={showPassword} />
                  </button>
                </div>
                <ul className="mt-2 grid grid-cols-2 gap-1 text-[11px]">
                  {passwordChecks.map((c) => (
                    <li key={c.label} className={c.ok ? 'font-semibold text-[#6D4C12]' : 'text-[#967568]'}>
                      {c.ok ? '✓' : '•'} {c.label}
                    </li>
                  ))}
                </ul>
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-xl bg-[#E39A7B] py-2.5 text-sm font-bold text-[#2D1E18] hover:bg-[#d78665] disabled:opacity-60 transition cursor-pointer"
              >
                {submitting ? 'Creating account...' : 'Create Security Account'}
              </button>
              {fbReady && (
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => handleFirebaseEmailAuth(true)}
                  className="w-full rounded-xl border border-[#DBB06B] bg-[#FFF6E5] py-2 text-xs font-semibold text-[#5C3D0E] hover:bg-[#DBB06B]/25 disabled:opacity-60 transition cursor-pointer"
                >
                  Register via Firebase Email/Password
                </button>
              )}
            </form>
          )}

          {tab === 'forgot' && (
            <form onSubmit={handleResetPassword} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Account Email</label>
                <div className="flex gap-2">
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="flex-1 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                  />
                  <button
                    type="button"
                    onClick={handleRequestReset}
                    className="rounded-xl border border-[#DBB06B] bg-[#FFD3AC]/45 px-3 py-2 text-xs font-semibold text-[#2D1E18] hover:bg-[#FFD3AC] transition cursor-pointer"
                  >
                    Get Token
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#5C4339]">Reset Token</label>
                <input
                  type="text"
                  required
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="RST-XXXXXXXX"
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#5C4339]">New Password</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3.5 py-2 pr-10 text-sm text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[#7C5C4E] hover:text-[#2D1E18]"
                  >
                    <EyeIcon open={showPassword} />
                  </button>
                </div>
                <ul className="mt-2 grid grid-cols-2 gap-1 text-[11px]">
                  {passwordChecks.map((c) => (
                    <li key={c.label} className={c.ok ? 'font-semibold text-[#6D4C12]' : 'text-[#967568]'}>
                      {c.ok ? '✓' : '•'} {c.label}
                    </li>
                  ))}
                </ul>
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-xl bg-[#E39A7B] py-2.5 text-sm font-bold text-[#2D1E18] hover:bg-[#d78665] disabled:opacity-60 transition cursor-pointer"
              >
                Reset Password
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
