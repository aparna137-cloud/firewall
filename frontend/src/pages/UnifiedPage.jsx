import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function UnifiedPage({ offlineEnabled, onModeChange, onOfflineChange }) {
  const [unified, setUnified] = useState(null);
  const [offlineStatus, setOfflineStatus] = useState(null);
  const [blockedDomainsText, setBlockedDomainsText] = useState('');
  const [dnsQuery, setDnsQuery] = useState('malicious-c2.example');
  const [dnsResult, setDnsResult] = useState(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [uRes, oRes] = await Promise.all([
      apiRequest('/api/unified'),
      apiRequest('/api/system/offline-status'),
    ]);
    setUnified(uRes.unified);
    setBlockedDomainsText((uRes.unified?.dns_shield?.blocked_domains || []).join(', '));
    setOfflineStatus(oRes);
    if (onModeChange && uRes.unified?.firewall?.mode) onModeChange(uRes.unified.firewall.mode);
    if (onOfflineChange) onOfflineChange(Boolean(oRes.offline_mode_enabled));
  };

  useEffect(() => {
    load().catch(() => {});
  }, [offlineEnabled]);

  const saveUnified = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const payload = {
        ips_enabled: unified.ips.enabled,
        ips_sensitivity: unified.ips.sensitivity,
        vpn_enabled: unified.vpn.enabled,
        vpn_subnet: unified.vpn.subnet,
        vpn_require_mfa: unified.vpn.require_mfa,
        dns_shield_enabled: unified.dns_shield.enabled,
        dns_doh_enabled: unified.dns_shield.doh_enabled,
        dns_blocked_domains: blockedDomainsText.split(',').map((d) => d.trim()).filter(Boolean),
        app_protection_enabled: unified.applications.enabled,
        offline_mode_enabled: unified.offline_mode_enabled,
      };
      const res = await apiRequest('/api/unified', { method: 'PUT', body: payload });
      setUnified(res.unified);
      if (onOfflineChange) onOfflineChange(Boolean(res.unified.offline_mode_enabled));
      await load();
      setNotice('Unified security configuration saved.');
    } catch (err) {
      setError(err.message);
    }
  };

  const applyOneClick = async (preset) => {
    setError('');
    setNotice('');
    try {
      const res = await apiRequest('/api/firewall/one-click-secure', {
        method: 'POST',
        body: { preset },
      });
      setNotice(res.summary);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const testDns = async () => {
    const res = await apiRequest('/api/unified/dns-check', {
      method: 'POST',
      body: { domain: dnsQuery },
    });
    setDnsResult(res);
  };

  if (!unified) return <p className="text-sm text-slate-400">Loading unified security console...</p>;

  return (
    <div className="space-y-6">
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-indigo-500/30 bg-indigo-950/25 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">One-Click Security</h3>
            <p className="mt-1 text-xs text-slate-400">
              Automatically configure Firewall, OWASP rules, IPS, DNS Shield, and Website protection in one click.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <button
              onClick={() => applyOneClick('essential')}
              className="rounded-lg bg-indigo-600 px-3.5 py-2 font-semibold text-white hover:bg-indigo-500"
            >
              Essential Protection
            </button>
            <button
              onClick={() => applyOneClick('strict')}
              className="rounded-lg bg-rose-600 px-3.5 py-2 font-semibold text-white hover:bg-rose-500"
            >
              Strict Lockdown
            </button>
            <button
              onClick={() => applyOneClick('monitor')}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 font-semibold text-slate-200 hover:bg-slate-800"
            >
              Safe Monitor
            </button>
          </div>
        </div>
      </div>

      <form onSubmit={saveUnified} className="space-y-6">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">IPS (Intrusion Prevention System)</h3>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={unified.ips.enabled}
                  onChange={(e) =>
                    setUnified({ ...unified, ips: { ...unified.ips, enabled: e.target.checked } })
                  }
                />
                Enabled
              </label>
            </div>
            <p className="text-xs text-slate-400">
              Detects port scans, brute-force bursts, and known exploit signatures in real time.
            </p>
            <div>
              <label className="mb-1 block text-xs text-slate-400">IPS Sensitivity</label>
              <select
                value={unified.ips.sensitivity}
                onChange={(e) =>
                  setUnified({ ...unified, ips: { ...unified.ips, sensitivity: e.target.value } })
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                <option value="low">Low (Minimal false positives)</option>
                <option value="balanced">Balanced (Recommended)</option>
                <option value="high">High (Aggressive prevention)</option>
              </select>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">VPN Access Policy</h3>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={unified.vpn.enabled}
                  onChange={(e) =>
                    setUnified({ ...unified, vpn: { ...unified.vpn, enabled: e.target.checked } })
                  }
                />
                Enabled
              </label>
            </div>
            <p className="text-xs text-slate-400">
              Secures remote admin tunnels and internal network access with Zero-Trust policies.
            </p>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-400">VPN Subnet</label>
                <input
                  value={unified.vpn.subnet}
                  onChange={(e) =>
                    setUnified({ ...unified, vpn: { ...unified.vpn, subnet: e.target.value } })
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>
              <label className="mt-5 flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={unified.vpn.require_mfa}
                  onChange={(e) =>
                    setUnified({ ...unified, vpn: { ...unified.vpn, require_mfa: e.target.checked } })
                  }
                />
                Require MFA on VPN
              </label>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">DNS Shield</h3>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={unified.dns_shield.enabled}
                  onChange={(e) =>
                    setUnified({
                      ...unified,
                      dns_shield: { ...unified.dns_shield, enabled: e.target.checked },
                    })
                  }
                />
                Enabled
              </label>
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={unified.dns_shield.doh_enabled}
                onChange={(e) =>
                  setUnified({
                    ...unified,
                    dns_shield: { ...unified.dns_shield, doh_enabled: e.target.checked },
                  })
                }
              />
              Encrypted DNS-over-HTTPS (DoH) Policy
            </label>
            <div className="text-xs">
              <label className="mb-1 block text-slate-400">Blocked Domains (comma-separated)</label>
              <input
                value={blockedDomainsText}
                onChange={(e) => setBlockedDomainsText(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
            </div>
            <div className="flex gap-2 pt-1 text-xs">
              <input
                value={dnsQuery}
                onChange={(e) => setDnsQuery(e.target.value)}
                placeholder="Test domain..."
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
              />
              <button
                type="button"
                onClick={testDns}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-200 hover:bg-slate-800"
              >
                Test DNS
              </button>
            </div>
            {dnsResult && (
              <p className={`text-xs ${dnsResult.action === 'blocked' ? 'text-rose-300' : 'text-emerald-300'}`}>
                {dnsResult.domain}: <strong>{dnsResult.action.toUpperCase()}</strong> — {dnsResult.reason}
              </p>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Applications & Offline Operations</h3>
              <label className="flex items-center gap-2 text-xs text-cyan-300">
                <input
                  type="checkbox"
                  checked={unified.offline_mode_enabled}
                  onChange={(e) =>
                    setUnified({ ...unified, offline_mode_enabled: e.target.checked })
                  }
                />
                Strict Offline Mode
              </label>
            </div>
            <p className="text-xs text-slate-400">
              Protected Applications: {unified.applications.protected_apps} / {unified.applications.total_apps} active.
            </p>
            <div className="space-y-1.5 text-xs">
              {(offlineStatus?.components || []).map((c) => (
                <div key={c.name} className="flex items-center justify-between rounded bg-slate-950/70 px-3 py-1.5">
                  <span className="text-slate-300">{c.name}</span>
                  <span className="text-emerald-300">{c.detail}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-indigo-500"
          >
            Save Unified Security Configuration
          </button>
        </div>
      </form>
    </div>
  );
}
