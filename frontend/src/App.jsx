import React, { useEffect, useState } from 'react';
import { apiRequest } from './api/client';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';
import { AuthPage } from './pages/AuthPage';
import { DashboardPage } from './pages/DashboardPage';
import { WebControlPage } from './pages/WebControlPage';
import { WebsitesPage } from './pages/WebsitesPage';
import { AttacksPage } from './pages/AttacksPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { PricingPage } from './pages/PricingPage';
import { ProfilePage } from './pages/ProfilePage';

function AppShell() {
  const { token, loading } = useAuth();
  const [page, setPage] = useState('dashboard');
  const [firewallMode, setFirewallMode] = useState('blocking');
  const [switchingMode, setSwitchingMode] = useState(false);
  const [internetConnected, setInternetConnected] = useState(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );
  const [forceOffline, setForceOffline] = useState(false);
  const [switchingOffline, setSwitchingOffline] = useState(false);

  const syncConnectivity = async () => {
    if (!token) return;
    const browserOnline = typeof navigator !== 'undefined' ? navigator.onLine : true;
    try {
      const offRes = await apiRequest('/api/system/offline-status');
      const serverInternet = Boolean(offRes?.internet_connected);
      setInternetConnected(browserOnline && serverInternet);
      setForceOffline(Boolean(offRes?.force_offline));
    } catch {
      setInternetConnected(browserOnline);
    }
  };

  useEffect(() => {
    if (!token) return;
    apiRequest('/api/firewall/settings')
      .then((fwRes) => {
        if (fwRes?.config?.mode) setFirewallMode(fwRes.config.mode);
      })
      .catch(() => {});
    syncConnectivity();

    const onBrowserOnline = () => syncConnectivity();
    const onBrowserOffline = () => setInternetConnected(false);
    window.addEventListener('online', onBrowserOnline);
    window.addEventListener('offline', onBrowserOffline);
    const interval = setInterval(syncConnectivity, 15000);

    return () => {
      window.removeEventListener('online', onBrowserOnline);
      window.removeEventListener('offline', onBrowserOffline);
      clearInterval(interval);
    };
  }, [token]);

  const handleToggleMode = async (requestedMode) => {
    const nextMode =
      requestedMode === 'blocking' || requestedMode === 'monitoring'
        ? requestedMode
        : firewallMode === 'blocking'
        ? 'monitoring'
        : 'blocking';
    if (nextMode === firewallMode) return;
    setSwitchingMode(true);
    try {
      const res = await apiRequest('/api/firewall/mode', {
        method: 'PATCH',
        body: { mode: nextMode },
      });
      setFirewallMode(res.mode || nextMode);
    } finally {
      setSwitchingMode(false);
    }
  };

  const handleToggleOffline = async () => {
    const nextForce = !forceOffline;
    setSwitchingOffline(true);
    try {
      const res = await apiRequest('/api/system/offline-mode', {
        method: 'PUT',
        body: { enabled: nextForce },
      });
      const browserOnline = typeof navigator !== 'undefined' ? navigator.onLine : true;
      setForceOffline(Boolean(res.force_offline));
      setInternetConnected(browserOnline && Boolean(res.internet_connected));
    } finally {
      setSwitchingOffline(false);
    }
  };

  const effectiveOffline = forceOffline || !internetConnected;

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Loading SentinelWAF...
      </div>
    );
  }

  if (!token) {
    return <AuthPage />;
  }

  const renderPage = () => {
    switch (page) {
      case 'dashboard':
        return (
          <DashboardPage
            firewallMode={firewallMode}
            onModeChange={setFirewallMode}
            onOfflineChange={setForceOffline}
            onNavigate={setPage}
          />
        );
      case 'webcontrol':
        return <WebControlPage />;
      case 'websites':
        return <WebsitesPage />;
      case 'attacks':
        return <AttacksPage />;
      case 'reports':
        return <ReportsPage />;
      case 'settings':
        return <SettingsPage firewallMode={firewallMode} onModeChange={setFirewallMode} />;
      case 'pricing':
        return <PricingPage />;
      case 'profile':
        return <ProfilePage />;
      default:
        return (
          <DashboardPage
            firewallMode={firewallMode}
            onModeChange={setFirewallMode}
            onOfflineChange={setForceOffline}
            onNavigate={setPage}
          />
        );
    }
  };

  return (
    <Layout
      activePage={page}
      onNavigate={setPage}
      firewallMode={firewallMode}
      onToggleMode={handleToggleMode}
      switchingMode={switchingMode}
      offlineEnabled={effectiveOffline}
      internetConnected={internetConnected}
      forceOffline={forceOffline}
      onToggleOffline={handleToggleOffline}
      switchingOffline={switchingOffline}
    >
      {renderPage()}
    </Layout>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}
