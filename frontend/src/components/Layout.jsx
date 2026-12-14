import React from 'react';
import { useAuth } from '../context/AuthContext';

const NAV_GROUPS = [
  {
    group: 'Overview & Telemetry',
    items: [
      { id: 'overview', label: '1. Security Overview' },
      { id: 'unified-events', label: '2. Unified Events' },
      { id: 'connections', label: '3. Connection Monitoring' },
      { id: 'detection-matrix', label: '4. Attack Detection Matrix' },
    ],
  },
  {
    group: 'Investigation',
    items: [
      { id: 'threat-intel', label: '5. Threat Intelligence' },
      { id: 'network-discovery', label: '6. Network Discovery' },
      { id: 'host-profile', label: '7. Host Profiles' },
      { id: 'incidents', label: '8. Incident Management' },
    ],
  },
  {
    group: 'Policy & Analytics',
    items: [
      { id: 'policies', label: '9. Firewall Policies' },
      { id: 'webcontrol', label: 'Web Filtering Proxy' },
      { id: 'analytics', label: '10. Security Analytics' },
      { id: 'reports', label: '11. Reports' },
    ],
  },
  {
    group: 'Operations & Governance',
    items: [
      { id: 'notifications', label: '12. Notifications' },
      { id: 'system-health', label: '13. System Health' },
      { id: 'audit-logs', label: '14. Audit Logs' },
      { id: 'settings', label: '15. Settings' },
    ],
  },
];

const ALL_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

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
  unreadNotifications = 0,
  children,
}) {
  const { user, logout } = useAuth();
  const isBlocking = firewallMode === 'blocking';
  const isOffline = offlineEnabled || !internetConnected;

  return (
    <div className="flex min-h-screen bg-[#070c18] text-slate-100">
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-[#0b1222] md:flex print:hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-sky-700 text-xs font-bold text-white">
              SW
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-white">SENTINELWAF</h1>
              <p className="text-[11px] text-slate-400">Security Management Center</p>
            </div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto space-y-4 p-3">
          {NAV_GROUPS.map((grp) => (
            <div key={grp.group} className="space-y-1">
              <p className="px-2.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {grp.group}
              </p>
              {grp.items.map((item) => {
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onNavigate(item.id)}
                    className={`flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-left text-xs font-medium transition ${
                      active
                        ? 'bg-sky-700 text-white'
                        : 'text-slate-300 hover:bg-slate-800/70 hover:text-white'
                    }`}
                  >
                    <span>{item.label}</span>
                    {item.id === 'notifications' && unreadNotifications > 0 && (
                      <span className="rounded bg-rose-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
                        {unreadNotifications}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs text-slate-400">
          <p className="font-semibold text-slate-200">{user?.organization?.name}</p>
          <p className="mt-0.5 text-[11px] text-sky-400">{user?.role_label || user?.role}</p>
          <p className="mt-0.5 capitalize text-[11px]">Plan: {user?.organization?.plan || 'cloud'}</p>
          <button
            type="button"
            onClick={logout}
            className="mt-3 w-full rounded border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex flex-1 flex-col min-w-0">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-[#0b1222] px-5 py-3 print:hidden">
          <div className="flex items-center gap-3 md:hidden">
            <span className="font-bold text-white text-sm">SENTINELWAF</span>
            <select
              value={activePage}
              onChange={(e) => onNavigate(e.target.value)}
              className="rounded border border-slate-700 bg-[#070c18] px-2.5 py-1 text-xs text-slate-200"
            >
              {ALL_ITEMS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>

          <div className="hidden md:flex items-center gap-3">
            <h2 className="text-sm font-semibold text-white">
              {ALL_ITEMS.find((n) => n.id === activePage)?.label || 'Security Overview'}
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('attacks-legacy')}
              className="rounded border border-slate-800 px-2 py-0.5 text-[11px] text-slate-400 hover:border-slate-700 hover:text-slate-200"
              title="Open classic single-page Attack Monitoring view"
            >
              Classic Combined View
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              role="switch"
              aria-checked={isOffline}
              disabled={switchingOffline || !onToggleOffline}
              onClick={onToggleOffline}
              className={`flex items-center gap-2 rounded-md border px-2.5 py-1 text-xs font-semibold transition cursor-pointer disabled:opacity-60 ${
                isOffline
                  ? 'border-slate-700 bg-slate-900 text-sky-300'
                  : 'border-emerald-700/60 bg-emerald-950/40 text-emerald-300'
              }`}
            >
              <span className={`h-2 w-2 rounded-full ${isOffline ? 'bg-sky-400' : 'bg-emerald-400'}`} />
              <span>{isOffline ? 'Offline Mode' : 'Online'}</span>
            </button>

            <div role="group" aria-label="Firewall mode toggle" className="inline-flex items-center rounded-md border border-slate-800 bg-[#070c18] p-0.5">
              <button
                type="button"
                disabled={switchingMode || !onToggleMode}
                onClick={() => !isBlocking && onToggleMode && onToggleMode('blocking')}
                className={`rounded px-2.5 py-1 text-xs font-semibold transition ${
                  isBlocking ? 'bg-emerald-700 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Blocking
              </button>
              <button
                type="button"
                disabled={switchingMode || !onToggleMode}
                onClick={() => isBlocking && onToggleMode && onToggleMode('monitoring')}
                className={`rounded px-2.5 py-1 text-xs font-semibold transition ${
                  !isBlocking ? 'bg-amber-600 text-slate-950' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Monitoring
              </button>
            </div>

            <span className="hidden text-xs text-slate-400 sm:inline">{user?.email}</span>
          </div>
        </header>

        <main className="flex-1 p-5">{children}</main>
      </div>
    </div>
  );
}
