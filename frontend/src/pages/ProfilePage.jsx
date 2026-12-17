import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';

export function ProfilePage() {
  const { setUser, logout } = useAuth();
  const [profile, setProfile] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [twoFactor, setTwoFactor] = useState(false);
  const [timeoutMin, setTimeoutMin] = useState(480);
  const [firebaseStatus, setFirebaseStatus] = useState(null);
  const [firebaseUid, setFirebaseUid] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [res, fb] = await Promise.all([
      apiRequest('/api/profile'),
      apiRequest('/api/firebase/status').catch(() => null),
    ]);
    setProfile(res.user);
    setUser(res.user);
    setFullName(res.user.full_name);
    setOrgName(res.user.organization?.name || '');
    setTwoFactor(Boolean(res.user.two_factor_enabled));
    setTimeoutMin(res.user.session_timeout_minutes || 480);
    setSessions(res.active_sessions || []);
    if (fb) setFirebaseStatus(fb);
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

  const linkFirebase = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res = await apiRequest('/api/firebase/auth/link', {
        method: 'POST',
        body: { firebase_uid: firebaseUid.trim() },
      });
      setNotice(`Linked Firebase UID ${res.firebase_uid} to your profile.`);
      setFirebaseUid('');
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const syncFirebase = async () => {
    setError('');
    setNotice('');
    try {
      const res = await apiRequest('/api/firebase/sync-snapshot', { method: 'POST' });
      setNotice(`Firebase Hybrid Sync (${res.mode}): ${res.total_documents} documents processed (${res.queued_count} queued locally, ${res.synced_count} synced).`);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const revokeSession = async (id) => {
    await apiRequest(`/api/profile/sessions/${id}/revoke`, { method: 'POST' });
    await load();
  };

  if (!profile) return <p className="text-sm text-[#6E5045]">Loading profile...</p>;

  return (
    <div className="space-y-6">
      {notice && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-4 py-2.5 text-xs font-medium text-[#5C3D0E]">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-4 py-2.5 text-xs font-medium text-[#7A1E17]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form onSubmit={updateInfo} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#2D1E18]">Account Information</h3>
            <span className="rounded-full border border-[#FFD3AC] bg-[#FFD3AC]/40 px-2.5 py-0.5 text-[10px] font-bold uppercase text-[#6E4523]">
              {profile.role}
            </span>
          </div>
          <div className="text-xs text-[#6E5045]">
            Email: <span className="font-semibold text-[#2D1E18]">{profile.email}</span>
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold text-[#6E5045]">Full Name</label>
            <input
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-sm text-[#2D1E18]"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold text-[#6E5045]">Organization</label>
            <input
              required
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-sm text-[#2D1E18]"
            />
          </div>
          <button type="submit" className="rounded-xl bg-[#E39A7B] px-4 py-2 text-xs font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
            Update Account
          </button>
        </form>

        <form onSubmit={changePassword} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
          <h3 className="text-sm font-bold text-[#2D1E18]">Change Password</h3>
          <div>
            <label className="mb-1 block text-xs font-semibold text-[#6E5045]">Current Password</label>
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-sm text-[#2D1E18]"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold text-[#6E5045]">New Password</label>
            <input
              type="password"
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-sm text-[#2D1E18]"
            />
          </div>
          <button type="submit" className="rounded-xl bg-[#E39A7B] px-4 py-2 text-xs font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
            Update Password
          </button>
        </form>
      </div>

      {/* Hybrid Firebase Integration Status & UID Binding */}
      {firebaseStatus && (
        <div className="rounded-2xl border border-[#FFD3AC] bg-[#FFFDF9] p-5 space-y-3 text-xs shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-[#2D1E18]">Firebase Authentication &amp; Real-Time Cloud Sync</h3>
              <p className="text-[#6E5045]">
                Mode: <strong className="uppercase">{firebaseStatus.mode}</strong> ({firebaseStatus.project_id || 'Unset'}) · Startup Connected: <strong>{firebaseStatus.auto_sync?.startup_connected ? 'Yes (Auto-Syncing)' : 'No'}</strong> · Web SDK: <strong>{firebaseStatus.web_sdk_configured ? 'Active' : 'Needs Web API Key'}</strong>
              </p>
              <p className="mt-0.5 text-[#8B6A5C]">
                Last Real-Time Sync: {firebaseStatus.auto_sync?.last_sync_at || 'Pending'} · Sync Cycles: {firebaseStatus.auto_sync?.sync_cycles ?? 0} · Queued: {firebaseStatus.sync_stats?.queued ?? 0} · Synced: {firebaseStatus.sync_stats?.synced ?? 0}
              </p>
            </div>
            <button type="button" onClick={syncFirebase} className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-3 py-1.5 font-semibold text-[#5C3D0E] hover:bg-[#DBB06B]/30 cursor-pointer">
              Sync Snapshot Now
            </button>
          </div>
          {firebaseStatus.auto_sync?.last_error && (
            <p className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/25 px-3 py-1.5 text-[#7A1E17]">
              Sync Notice: {firebaseStatus.auto_sync.last_error}
            </p>
          )}
          <form onSubmit={linkFirebase} className="flex flex-wrap gap-2">
            <input
              required
              value={firebaseUid}
              onChange={(e) => setFirebaseUid(e.target.value)}
              placeholder="Enter Firebase Auth UID to link..."
              className="min-w-[220px] flex-1 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
            <button type="submit" className="rounded-xl bg-[#E39A7B] px-4 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
              Link Firebase UID
            </button>
          </form>
        </div>
      )}

      <form onSubmit={updateSecurity} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-4 shadow-sm">
        <h3 className="text-sm font-bold text-[#2D1E18]">Account Security &amp; Theme Overview</h3>
        <div className="flex flex-wrap items-center gap-6 text-xs">
          <label className="flex items-center gap-2 font-medium text-[#2D1E18]">
            <input
              type="checkbox"
              checked={twoFactor}
              onChange={(e) => setTwoFactor(e.target.checked)}
              className="h-4 w-4 rounded"
            />
            Require Multi-Factor Authentication (2FA)
          </label>
          <div className="flex items-center gap-2">
            <span className="text-[#6E5045]">Session Timeout (minutes):</span>
            <input
              type="number"
              min={15}
              max={1440}
              value={timeoutMin}
              onChange={(e) => setTimeoutMin(e.target.value)}
              className="w-24 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-2.5 py-1.5 text-[#2D1E18]"
            />
          </div>
          <span className="rounded-full border border-[#FFD3AC] bg-[#FFD3AC]/40 px-3 py-1 font-semibold text-[#6E4523]">
            Active Theme: Warm Terracotta &amp; Peach SaaS
          </span>
          <button type="submit" className="rounded-xl bg-[#E39A7B] px-4 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
            Save Security Settings
          </button>
          <button type="button" onClick={logout} className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-4 py-2 font-bold text-[#7A1E17] hover:bg-[#FFB5AB]/60 cursor-pointer">
            Sign Out
          </button>
        </div>
      </form>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm">
        <h3 className="mb-3 text-sm font-bold text-[#2D1E18]">Active Sessions</h3>
        <div className="divide-y divide-[#F3DFCE] text-xs">
          {sessions.map((s) => (
            <div key={s.id} className="flex items-center justify-between py-2.5">
              <div>
                <p className="font-mono font-semibold text-[#2D1E18]">{s.ip_address || '127.0.0.1'}</p>
                <p className="text-[#8B6A5C]">{s.user_agent || 'Browser Session'}</p>
              </div>
              <button
                type="button"
                onClick={() => revokeSession(s.id)}
                className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3 py-1 font-semibold text-[#7A1E17] hover:bg-[#FFB5AB]/60 cursor-pointer"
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
