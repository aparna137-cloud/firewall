import React, { useEffect, useState } from 'react';
import { apiRequest } from './api/client';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';
import { AuthPage } from './pages/AuthPage';
import { DashboardPage } from './pages/DashboardPage';
import { WebControlPage } from './pages/WebControlPage';
import { AttacksPage } from './pages/AttacksPage';
import { ReportsPage } from './pages/ReportsPage';
import { SecurityOverviewPage } from './pages/enterprise/SecurityOverviewPage';
import { UnifiedEventsPage } from './pages/enterprise/UnifiedEventsPage';
import { ConnectionMonitoringPage, DetectionMatrixPage } from './pages/enterprise/ConnectionsAndMatrixPages';
import { ThreatIntelPage } from './pages/enterprise/ThreatIntelPage';
import { HostProfilePage, NetworkDiscoveryPage } from './pages/enterprise/DiscoveryAndHostPages';
import { IncidentsPage } from './pages/enterprise/IncidentsPage';
import { FirewallPoliciesPage, SecurityAnalyticsPage } from './pages/enterprise/PoliciesAndAnalyticsPages';
import { DlpEventsAndAlertsPage, DlpOverviewPage, DlpPoliciesPage } from './pages/enterprise/DlpPages';
import { AuditLogsPage, NotificationsPage, SystemHealthPage } from './pages/enterprise/OperationsAndAdminPages';
import { EnterpriseSettingsShell } from './pages/enterprise/EnterpriseSettingsShell';

function AppShell() {
  const { token, loading } = useAuth();
  const [page, setPage] = useState('overview');
  const [firewallMode, setFirewallMode] = useState('blocking');
  const [switchingMode, setSwitchingMode] = useState(false);
  const [internetConnected, setInternetConnected] = useState(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );
  const [forceOffline, setForceOffline] = useState(false);
  const [switchingOffline, setSwitchingOffline] = useState(false);
  const [unreadNotifications, setUnreadNotifications] = useState(0);

  // Cross-page navigation drilldowns
  const [eventDrillFilters, setEventDrillFilters] = useState(null);
  const [selectedHostKey, setSelectedHostKey] = useState('');
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);

  const syncConnectivity = async () => {
    if (!token) return;
    const browserOnline = typeof navigator !== 'undefined' ? navigator.onLine : true;
    try {
      const [offRes, notifRes] = await Promise.all([
        apiRequest('/api/system/offline-status'),
        apiRequest('/api/notifications?limit=10').catch(() => ({ unacknowledged_count: 0 })),
      ]);
      const serverInternet = Boolean(offRes?.internet_connected);
      setInternetConnected(browserOnline && serverInternet);
      setForceOffline(Boolean(offRes?.force_offline));
      setUnreadNotifications(Number(notifRes?.unacknowledged_count || 0));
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

  const drillToEvents = (filters = {}) => {
    setEventDrillFilters({ ...filters });
    setPage('unified-events');
  };

  const openHostProfile = (hostKey) => {
    setSelectedHostKey(hostKey);
    setPage('host-profile');
  };

  const openIncident = (incidentId) => {
    setSelectedIncidentId(incidentId);
    setPage('incidents');
  };

  const effectiveOffline = forceOffline || !internetConnected;

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#FDF7F1] text-sm font-medium text-[#6E5045]">
        Loading SentinelWAF Intelligent Firewall...
      </div>
    );
  }

  if (!token) {
    return <AuthPage />;
  }

  const renderPage = () => {
    switch (page) {
      case 'overview':
        return <SecurityOverviewPage onNavigate={setPage} onDrillEvents={drillToEvents} />;
      case 'unified-events':
        return (
          <UnifiedEventsPage
            initialFilters={eventDrillFilters}
            onNavigateHost={openHostProfile}
            onNavigateIncident={openIncident}
          />
        );
      case 'connections':
        return <ConnectionMonitoringPage />;
      case 'detection-matrix':
        return <DetectionMatrixPage />;
      case 'threat-intel':
        return <ThreatIntelPage />;
      case 'network-discovery':
        return <NetworkDiscoveryPage onSelectHost={openHostProfile} />;
      case 'host-profile':
        return <HostProfilePage initialHostKey={selectedHostKey} onSelectHost={setSelectedHostKey} />;
      case 'incidents':
        return <IncidentsPage initialIncidentId={selectedIncidentId} />;
      case 'policies':
        return <FirewallPoliciesPage />;
      case 'dlp-overview':
        return <DlpOverviewPage onNavigate={setPage} />;
      case 'dlp-policies':
        return <DlpPoliciesPage />;
      case 'dlp-events':
        return <DlpEventsAndAlertsPage onNavigate={setPage} />;
      case 'webcontrol':
        return <WebControlPage />;
      case 'analytics':
        return <SecurityAnalyticsPage onDrillEvents={drillToEvents} />;
      case 'reports':
        return <ReportsPage />;
      case 'notifications':
        return <NotificationsPage />;
      case 'system-health':
        return <SystemHealthPage />;
      case 'audit-logs':
        return <AuditLogsPage />;
      case 'settings':
        return <EnterpriseSettingsShell firewallMode={firewallMode} onModeChange={setFirewallMode} />;
      case 'attacks-legacy':
        return <AttacksPage />;
      case 'dashboard':
        return (
          <DashboardPage
            firewallMode={firewallMode}
            onModeChange={setFirewallMode}
            onOfflineChange={setForceOffline}
            onNavigate={setPage}
          />
        );
      default:
        return <SecurityOverviewPage onNavigate={setPage} onDrillEvents={drillToEvents} />;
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
      unreadNotifications={unreadNotifications}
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
