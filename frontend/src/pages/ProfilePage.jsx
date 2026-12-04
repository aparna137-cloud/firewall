import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';

export function ProfilePage() {
  const { setUser } = useAuth();
  const [profile, setProfile] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [twoFactor, setTwoFactor] = useState(false);
  const [timeoutMin, setTimeoutMin] = useState(480);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const res = await apiRequest('/api/profile');
    setProfile(res.user);
    setUser(res.user);
    setFullName(res.user.full_name);
    setOrgName(res.user.organization?.name || '');
    setTwoFactor(Boolean(res.user.two_factor_enabled));
    setTimeoutMin(res.user.session_timeout_minutes || 480);
    setSessions(res.active_sessions || []);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const updateInfo = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await apiRequest('/api/profile', {
        method: 'PUT',
        body: { full_name: fullName, organization_name: orgName },
      });
      await load();
      setNotice('Profile information updated.');
    } catch (err) {
      setError(err.message);
    }
  };

  const changePassword = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res = await apiRequest('/api/profile/change-password', {
        method: 'POST',
        body: { current_password: currentPassword, new_password: newPassword },
      });
      setCurrentPassword('');
      setNewPassword('');
      setNotice(res.message);
    } catch (err) {
      setError(err.message);
    }
  };

  const updateSecurity = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await apiRequest('/api/profile/security', {
        method: 'PUT',
        body: { two_factor_enabled: twoFactor, session_timeout_minutes: Number(timeoutMin) },
      });
      await load();
      setNotice('Security preferences saved.');
    } catch (err) {
      setError(err.message);
    }
  };

  const revokeSession = async (id) => {
    await apiRequest(`/api/profile/sessions/${id}/revoke`, { method: 'POST' });
    await load();
  };

  if (!profile) return <p className="text-sm text-slate-400">Loading profile...</p>;

  return (
    <div className="space-y-6">
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form onSubmit={updateInfo} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Account Information</h3>
          <div className="text-xs text-slate-400">
            Email: <span className="text-slate-200">{profile.email}</span> · Role:{' '}
            <span className="uppercase text-indigo-300">{profile.role}</span>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Full Name</label>
            <input
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Organization</label>
            <input
              required
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <button type="submit" className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white">
            Update Account
          </button>
        </form>

        <form onSubmit={changePassword} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Change Password</h3>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Current Password</label>
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">New Password</label>
            <input
              type="password"
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <button type="submit" className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white">
            Update Password
          </button>
        </form>
      </div>

      <form onSubmit={updateSecurity} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <h3 className="text-sm font-semibold text-white">Account Security Settings</h3>
        <div className="flex flex-wrap items-center gap-6 text-xs">
          <label className="flex items-center gap-2 text-slate-200">
            <input
              type="checkbox"
              checked={twoFactor}
              onChange={(e) => setTwoFactor(e.target.checked)}
              className="h-4 w-4 rounded"
            />
            Require Multi-Factor Authentication (2FA)
          </label>
          <div className="flex items-center gap-2">
            <span className="text-slate-400">Session Timeout (minutes):</span>
            <input
              type="number"
              min={15}
              max={1440}
              value={timeoutMin}
              onChange={(e) => setTimeoutMin(e.target.value)}
              className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
            />
          </div>
          <button type="submit" className="rounded-lg bg-indigo-600 px-4 py-2 font-semibold text-white">
            Save Security Settings
          </button>
        </div>
      </form>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-3 text-sm font-semibold text-white">Active Sessions</h3>
        <div className="divide-y divide-slate-800 text-xs">
          {sessions.map((s) => (
            <div key={s.id} className="flex items-center justify-between py-2.5">
              <div>
                <p className="font-mono text-slate-200">{s.ip_address || '127.0.0.1'}</p>
                <p className="text-slate-400">{s.user_agent || 'Browser Session'}</p>
              </div>
              <button
                onClick={() => revokeSession(s.id)}
                className="rounded-md border border-rose-500/30 px-2.5 py-1 text-rose-300 hover:bg-rose-500/10"
              >
                Revoke
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
