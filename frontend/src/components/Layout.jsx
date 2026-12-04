import React from 'react';
import { useAuth } from '../context/AuthContext';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'websites', label: 'Websites' },
  { id: 'attacks', label: 'Attack Monitoring' },
  { id: 'reports', label: 'Security Reports' },
  { id: 'settings', label: 'Firewall Settings' },
  { id: 'profile', label: 'User Profile' },
];

export function Layout({ activePage, onNavigate, firewallMode, children }) {
  const { user, logout } = useAuth();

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
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/40 px-6 py-4">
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

          <div className="flex items-center gap-3">
            <span
              className={`rounded-full border px-3 py-1 text-xs font-semibold uppercase ${
                firewallMode === 'blocking'
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              Mode: {firewallMode || 'blocking'}
            </span>
            <span className="text-xs text-slate-400">{user?.email}</span>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
