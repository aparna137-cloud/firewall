import React from 'react';
import { useAuth } from '../context/AuthContext';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'webcontrol', label: 'Web Filtering' },
  { id: 'websites', label: 'Websites' },
  { id: 'attacks', label: 'Attack Monitoring' },
  { id: 'reports', label: 'Security Reports' },
  { id: 'settings', label: 'Firewall Settings' },
  { id: 'pricing', label: 'Plans & Pricing' },
  { id: 'profile', label: 'User Profile' },
];

export function Layout({
  activePage,
  onNavigate,
  firewallMode = 'blocking',
  onToggleMode,
  switchingMode = false,
  offlineEnabled = false,
  internetConnected = true,
  forceOffline = false,
  onToggleOffline,
  switchingOffline = false,
  children,
}) {
  const { user, logout } = useAuth();
  const isBlocking = firewallMode === 'blocking';
  const isOffline = offlineEnabled || !internetConnected;

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-64 flex-col border-r border-slate-800 bg-slate-900/70 md:flex">
        <div className="border-b border-slate-800 px-6 py-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 font-bold text-white">
              SW
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">SentinelWAF</h1>
              <p className="text-[11px] text-slate-400">Intelligent WAF Platform</p>
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-4">
          {NAV_ITEMS.map((item) => {
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onNavigate(item.id)}
                className={`flex w-full items-center rounded-lg px-3.5 py-2.5 text-left text-sm font-medium transition ${
                  active
                    ? 'bg-indigo-600 text-white shadow-sm'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs text-slate-400">
          <p className="font-medium text-slate-200">{user?.organization?.name}</p>
          <p className="mt-0.5 capitalize">Plan: {user?.organization?.plan || 'cloud'}</p>
          <button
            onClick={logout}
            className="mt-3 w-full rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/40 px-6 py-3.5">
          <div className="flex items-center gap-3 md:hidden">
            <span className="font-bold text-white">SentinelWAF</span>
            <select
              value={activePage}
              onChange={(e) => onNavigate(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200"
            >
              {NAV_ITEMS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>

          <div className="hidden md:block">
            <h2 className="text-lg font-semibold text-white">
              {NAV_ITEMS.find((n) => n.id === activePage)?.label}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Automatic Online / Offline Mode Toggle Switch */}
            <button
              type="button"
              role="switch"
              aria-checked={isOffline}
              disabled={switchingOffline || !onToggleOffline}
              onClick={onToggleOffline}
              title={
                !internetConnected
                  ? 'No internet detected — running automatically in Offline Mode'
                  : forceOffline
                  ? 'Forced Offline Mode active (click to return to Online)'
                  : 'Connected to internet — Online (click to switch to Offline Mode)'
              }
              className={`group flex items-center gap-2.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition cursor-pointer disabled:opacity-60 ${
                isOffline
                  ? 'border-cyan-500/40 bg-cyan-950/40 text-cyan-200 hover:border-cyan-400/70'
                  : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200 hover:border-emerald-400/70'
              }`}
            >
              <span className="flex items-center gap-1.5">
                <span
                  className={`h-2 w-2 rounded-full ${
                    isOffline
                      ? 'bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.8)]'
                      : 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]'
                  }`}
                />
                <span>{isOffline ? 'Offline Mode' : 'Online'}</span>
              </span>
              <span
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition-colors ${
                  isOffline ? 'bg-cyan-500' : 'bg-emerald-500'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                    isOffline ? 'translate-x-4' : 'translate-x-0'
                  }`}
                />
              </span>
            </button>

            {/* Segmented Firewall Mode Switcher (Blocking <-> Monitoring) */}
            <div
              role="group"
              aria-label="Firewall mode toggle"
              className="inline-flex items-center rounded-xl border border-slate-800 bg-slate-950/90 p-1 shadow-inner"
            >
              <button
                type="button"
                disabled={switchingMode || !onToggleMode}
                onClick={() => !isBlocking && onToggleMode && onToggleMode('blocking')}
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-semibold transition ${
                  isBlocking
                    ? 'bg-emerald-600 text-white shadow-sm shadow-emerald-950'
                    : 'text-slate-400 hover:text-slate-200 cursor-pointer'
                }`}
              >
                <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="currentColor">
                  <path
                    fillRule="evenodd"
                    d="M10 1.944A11.954 11.954 0 012.166 5C2.056 5.649 2 6.319 2 7c0 5.225 3.34 9.67 8 11.317C14.66 16.67 18 12.225 18 7c0-.682-.057-1.35-.166-2.001A11.954 11.954 0 0110 1.944zM11 14a1 1 0 11-2 0 1 1 0 012 0zm0-7a1 1 0 10-2 0v3a1 1 0 102 0V7z"
                    clipRule="evenodd"
                  />
                </svg>
                <span>Blocking</span>
              </button>
              <button
                type="button"
                disabled={switchingMode || !onToggleMode}
                onClick={() => isBlocking && onToggleMode && onToggleMode('monitoring')}
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-semibold transition ${
                  !isBlocking
                    ? 'bg-amber-500 text-slate-950 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 cursor-pointer'
                }`}
              >
                <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="currentColor">
                  <path d="M10 12a2 2 0 100-4 2 2 0 000 4z" />
                  <path
                    fillRule="evenodd"
                    d="M.458 10C1.732 5.943 5.522 3 10 3s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S1.732 14.057.458 10zM14 10a4 4 0 11-8 0 4 4 0 018 0z"
                    clipRule="evenodd"
                  />
                </svg>
                <span>Monitoring</span>
              </button>
            </div>

            <span className="hidden text-xs text-slate-400 sm:inline">{user?.email}</span>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
