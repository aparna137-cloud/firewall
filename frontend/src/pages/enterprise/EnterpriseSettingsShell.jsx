import React, { useState } from 'react';
import { useAuth } from '../../context/AuthContext';
import { SettingsPage } from '../SettingsPage';
import { ProfilePage } from '../ProfilePage';
import { PricingPage } from '../PricingPage';
import { UserRbacPanel } from './OperationsAndAdminPages';

export function EnterpriseSettingsShell({ firewallMode, onModeChange, initialTab = 'firewall' }) {
  const { user } = useAuth();
  const isSuper = ['admin', 'super_admin'].includes(user?.role) || (user?.permissions || []).includes('manage_users');
  const [tab, setTab] = useState(initialTab);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-[#0d1526] p-2 text-xs">
        {[
          ['firewall', 'Firewall Configuration'],
          ...(isSuper ? [['rbac', 'Users & RBAC Roles']] : []),
          ['profile', 'User Profile & Sessions'],
          ['pricing', 'Plans & Deployment'],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`rounded px-3.5 py-2 font-semibold transition ${
              tab === id ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'firewall' && <SettingsPage firewallMode={firewallMode} onModeChange={onModeChange} />}
      {tab === 'rbac' && isSuper && <UserRbacPanel />}
      {tab === 'profile' && <ProfilePage />}
      {tab === 'pricing' && <PricingPage />}
    </div>
  );
}
