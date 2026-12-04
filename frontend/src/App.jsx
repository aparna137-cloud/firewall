import React, { useState } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';
import { AuthPage } from './pages/AuthPage';
import { DashboardPage } from './pages/DashboardPage';
import { WebsitesPage } from './pages/WebsitesPage';
import { AttacksPage } from './pages/AttacksPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { ProfilePage } from './pages/ProfilePage';

function AppShell() {
  const { token, loading } = useAuth();
  const [page, setPage] = useState('dashboard');
  const [firewallMode, setFirewallMode] = useState('blocking');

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
        return <DashboardPage onModeChange={setFirewallMode} />;
      case 'websites':
        return <WebsitesPage />;
      case 'attacks':
        return <AttacksPage />;
      case 'reports':
        return <ReportsPage />;
      case 'settings':
        return <SettingsPage onModeChange={setFirewallMode} />;
      case 'profile':
        return <ProfilePage />;
      default:
        return <DashboardPage onModeChange={setFirewallMode} />;
    }
  };

  return (
    <Layout activePage={page} onNavigate={setPage} firewallMode={firewallMode}>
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
