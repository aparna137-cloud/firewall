import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';

function NavIcon({ name, active }) {
  const cls = `h-4 w-4 shrink-0 ${active ? 'text-[#2D1E18]' : 'text-[#8B6A5C]'}`;
  switch (name) {
    case 'dashboard':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6" />
        </svg>
      );
    case 'network':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.141 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0" />
        </svg>
      );
    case 'firewall':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
        </svg>
      );
    case 'url':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35m0 0A7.5 7.5 0 1010.5 18a7.5 7.5 0 006.15-3.35z" />
        </svg>
      );
    case 'waf':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
        </svg>
      );
    case 'dlp':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
        </svg>
      );
    case 'alerts':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
        </svg>
      );
    case 'logs':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
        </svg>
      );
    default:
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.9}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
          <path strokeLinecap="round" strokeLinejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
        </svg>
      );
  }
}

const PRIMARY_SECTIONS = [
  { id: 'overview', label: 'Dashboard', icon: 'dashboard', children: [{ id: 'analytics', label: 'Security Analytics' }, { id: 'system-health', label: 'System Health' }] },
  { id: 'connections', label: 'Network Monitoring', icon: 'network', children: [{ id: 'network-discovery', label: 'LAN Device Discovery' }, { id: 'host-profile', label: 'Host Profiles' }] },
  { id: 'policies', label: 'Firewall Management', icon: 'firewall', children: [{ id: 'threat-intel', label: 'Threat Intelligence' }] },
  {
    id: 'dlp-overview',
    label: 'Data Loss Prevention',
    icon: 'dlp',
    children: [
      { id: 'dlp-policies', label: 'DLP Policies & Simulator' },
      { id: 'dlp-events', label: 'DLP Alerts & Events' },
    ],
  },
  { id: 'webcontrol', label: 'URL Scanner', icon: 'url', children: [] },
  { id: 'detection-matrix', label: 'WAF Monitoring', icon: 'waf', children: [{ id: 'attacks-legacy', label: 'Combined Attack View' }] },
  { id: 'notifications', label: 'Security Alerts', icon: 'alerts', children: [{ id: 'incidents', label: 'Incident Management' }] },
  { id: 'unified-events', label: 'Security Logs', icon: 'logs', children: [{ id: 'audit-logs', label: 'Audit Logs' }, { id: 'reports', label: 'Security Reports' }] },
  { id: 'settings', label: 'Settings', icon: 'settings', children: [] },
];

const ALL_ITEMS = PRIMARY_SECTIONS.flatMap((sec) => [sec, ...(sec.children || [])]);

export function Layout({
  activePage,
  onNavigate,
  firewallMode = 'blocking',
  onToggleMode,
  switchingMode = false,
  offlineEnabled = false,
  internetConnected = true,
  onToggleOffline,
  switchingOffline = false,
  unreadNotifications = 0,
  children,
}) {
  const { user, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const isBlocking = firewallMode === 'blocking';
  const isOffline = offlineEnabled || !internetConnected;

  const activeTitle = ALL_ITEMS.find((i) => i.id === activePage)?.label || 'Dashboard';

  const navigateAndClose = (id) => {
    onNavigate(id);
    setMobileOpen(false);
  };

  const renderSidebarBody = () => (
    <>
      <div className="border-b border-[#EED5BE] px-5 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-[#FFD3AC] via-[#E39A7B] to-[#DBB06B] text-xs font-extrabold text-[#2D1E18] shadow-sm">
            SW
          </div>
          <div>
            <h1 className="text-sm font-extrabold tracking-tight text-[#2D1E18]">SentinelWAF</h1>
            <p className="text-[11px] font-medium text-[#8B6A5C]">Intelligent Firewall</p>
          </div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto space-y-1.5 p-3">
        {PRIMARY_SECTIONS.map((sec) => {
          const isParentActive = activePage === sec.id || sec.children.some((c) => c.id === activePage);
          const isDirectActive = activePage === sec.id;
          return (
            <div key={sec.id} className="space-y-1">
              <button
                type="button"
                onClick={() => navigateAndClose(sec.id)}
                className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-xs font-semibold transition-all cursor-pointer ${
                  isDirectActive
                    ? 'bg-gradient-to-r from-[#FFD3AC] to-[#E39A7B] text-[#2D1E18] shadow-sm'
                    : isParentActive
                    ? 'bg-[#FFD3AC]/35 text-[#2D1E18]'
                    : 'text-[#5C4339] hover:bg-[#FAF0E6] hover:text-[#2D1E18]'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <NavIcon name={sec.icon} active={isDirectActive || isParentActive} />
                  <span>{sec.label}</span>
                </span>
                {sec.id === 'notifications' && unreadNotifications > 0 && (
                  <span className="rounded-full bg-[#FFB5AB] px-2 py-0.5 text-[10px] font-bold text-[#7A1E17]">
                    {unreadNotifications}
                  </span>
                )}
              </button>

              {sec.children.length > 0 && (
                <div className="ml-6 space-y-0.5 border-l border-[#EED5BE] pl-2.5">
                  {sec.children.map((sub) => {
                    const subActive = activePage === sub.id;
                    return (
                      <button
                        key={sub.id}
                        type="button"
                        onClick={() => navigateAndClose(sub.id)}
                        className={`block w-full rounded-lg px-2.5 py-1 text-left text-[11px] font-medium transition cursor-pointer ${
                          subActive
                            ? 'bg-[#FFD3AC]/60 font-semibold text-[#2D1E18]'
                            : 'text-[#8B6A5C] hover:bg-[#FAF0E6] hover:text-[#2D1E18]'
                        }`}
                      >
                        {sub.label}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </nav>

      <div className="border-t border-[#EED5BE] bg-[#FAF0E6]/70 p-4 text-xs">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[#E39A7B] font-bold text-[#2D1E18]">
            {(user?.full_name || user?.email || 'U').slice(0, 1).toUpperCase()}
          </div>
          <div className="min-w-0">
            <p className="truncate font-bold text-[#2D1E18]">{user?.full_name || user?.organization?.name}</p>
            <p className="truncate text-[11px] text-[#7A3519]">{user?.role_label || user?.role}</p>
          </div>
        </div>
        <p className="mt-2 truncate text-[11px] text-[#8B6A5C]">
          Org: {user?.organization?.name} · {user?.organization?.plan || 'cloud'}
        </p>
        <button
          type="button"
          onClick={logout}
          className="mt-3 w-full rounded-xl border border-[#E39A7B] bg-[#FFFDF9] px-3 py-1.5 text-xs font-semibold text-[#7A3519] hover:bg-[#FFB5AB]/35 transition cursor-pointer"
        >
          Sign Out
        </button>
      </div>
    </>
  );

  return (
    <div className="flex min-h-screen text-[#2D1E18]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-[#EED5BE] bg-[#FFF9F3] md:flex print:hidden">
        {renderSidebarBody()}
      </aside>

      {/* Mobile Drawer Overlay */}
      {mobileOpen && (
        <div onClick={() => setMobileOpen(false)} className="fixed inset-0 z-50 flex bg-[#2D1E18]/40 backdrop-blur-sm md:hidden">
          <aside onClick={(e) => e.stopPropagation()} className="flex h-full w-72 flex-col border-r border-[#EED5BE] bg-[#FFF9F3] shadow-2xl">
            {renderSidebarBody()}
          </aside>
        </div>
      )}

      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-[#EED5BE] bg-[#FFFDF9]/90 px-5 py-3 backdrop-blur-md print:hidden">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] p-2 text-[#2D1E18] md:hidden"
            >
              <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M4 6h16M4 12h16M4 18h16" />
              </svg>
            </button>
            <div>
              <h2 className="text-sm font-bold text-[#2D1E18]">{activeTitle}</h2>
              <p className="hidden text-[11px] text-[#8B6A5C] sm:block">
                Intelligent Firewall for Secure Remote Internet Access
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              role="switch"
              aria-checked={isOffline}
              disabled={switchingOffline || !onToggleOffline}
              onClick={onToggleOffline}
              className={`flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs font-semibold transition cursor-pointer disabled:opacity-60 ${
                isOffline
                  ? 'border-[#FFB5AB] bg-[#FFB5AB]/30 text-[#7A1E17]'
                  : 'border-[#DBB06B] bg-[#FFF6E5] text-[#6D4C12]'
              }`}
            >
              <span className={`h-2 w-2 rounded-full ${isOffline ? 'bg-[#E06D60]' : 'bg-[#DBB06B]'}`} />
              <span>{isOffline ? 'Offline Mode' : 'Online'}</span>
            </button>

            <div role="group" aria-label="Firewall mode toggle" className="inline-flex items-center rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] p-0.5">
              <button
                type="button"
                disabled={switchingMode || !onToggleMode}
                onClick={() => !isBlocking && onToggleMode && onToggleMode('blocking')}
                className={`rounded-lg px-3 py-1 text-xs font-semibold transition cursor-pointer ${
                  isBlocking ? 'bg-[#E39A7B] text-[#2D1E18] shadow-sm' : 'text-[#7C5C4E] hover:text-[#2D1E18]'
                }`}
              >
                Blocking
              </button>
              <button
                type="button"
                disabled={switchingMode || !onToggleMode}
                onClick={() => isBlocking && onToggleMode && onToggleMode('monitoring')}
                className={`rounded-lg px-3 py-1 text-xs font-semibold transition cursor-pointer ${
                  !isBlocking ? 'bg-[#DBB06B] text-[#2D1E18] shadow-sm' : 'text-[#7C5C4E] hover:text-[#2D1E18]'
                }`}
              >
                Monitoring
              </button>
            </div>

            <span className="hidden rounded-xl border border-[#EED5BE] bg-[#FAF0E6] px-2.5 py-1 text-xs font-medium text-[#5C4339] sm:inline">
              {user?.email}
            </span>
          </div>
        </header>

        <main className="animate-fade-slide flex-1 p-5">{children}</main>
      </div>
    </div>
  );
}
