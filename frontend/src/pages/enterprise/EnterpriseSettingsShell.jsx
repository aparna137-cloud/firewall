import React, { useState } from 'react';
import { useAuth } from '../../context/AuthContext';
import { SettingsPage } from '../SettingsPage';
import { ProfilePage } from '../ProfilePage';
import { PricingPage } from '../PricingPage';
import { UserRbacPanel } from './OperationsAndAdminPages';

export function EnterpriseSettingsShell({ firewallMode, onModeChange, initialTab = 'firewall' }) {
  const { user, logout } = useAuth();
  const isSuper = ['admin', 'super_admin'].includes(user?.role) || (user?.permissions || []).includes('manage_users');
  const [tab, setTab] = useState(initialTab);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-2.5 text-xs shadow-sm">
        <div className="flex flex-wrap items-center gap-2">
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
              className={`rounded-xl px-3.5 py-2 font-semibold transition cursor-pointer ${
                tab === id ? 'bg-[#E39A7B] text-[#2D1E18] shadow-sm' : 'text-[#6E5045] hover:bg-[#FAF0E6]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={logout}
          className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3.5 py-2 font-semibold text-[#7A1E17] hover:bg-[#FFB5AB]/60 transition cursor-pointer"
        >
          Sign Out
        </button>
      </div>

      {tab === 'firewall' && <SettingsPage firewallMode={firewallMode} onModeChange={onModeChange} />}
      {tab === 'rbac' && isSuper && <UserRbacPanel />}
      {tab === 'profile' && <ProfilePage />}
      {tab === 'pricing' && <PricingPage />}
    </div>
  );
}
