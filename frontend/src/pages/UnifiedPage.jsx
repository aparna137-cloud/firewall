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

  if (!unified) return <p className="text-sm text-[#8B6A5C]">Loading unified security console...</p>;

  return (
    <div className="space-y-6">
      {notice && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#DBB06B]/20 px-4 py-2.5 text-xs text-[#5C3D0E] font-medium">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-4 py-2.5 text-xs text-[#7A1E17]">
          {error}
        </div>
      )}

      <div className="rounded-2xl border border-[#E39A7B] bg-[#FFD3AC]/25 p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-[#2D1E18]">One-Click Security</h3>
            <p className="mt-1 text-xs text-[#6E5045]">
              Automatically configure Firewall, OWASP rules, IPS, DNS Shield, and Website protection in one click.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <button
              onClick={() => applyOneClick('essential')}
              className="rounded-xl bg-[#E39A7B] px-3.5 py-2 font-semibold text-[#2D1E18] hover:bg-[#d78665]"
            >
              Essential Protection
            </button>
            <button
              onClick={() => applyOneClick('strict')}
              className="rounded-xl bg-[#FFB5AB] px-3.5 py-2 font-semibold text-[#5B1711] hover:bg-[#f79d91]"
            >
              Strict Lockdown
            </button>
            <button
              onClick={() => applyOneClick('monitor')}
              className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3.5 py-2 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/50"
            >
              Safe Monitor
            </button>
          </div>
        </div>
      </div>

      <form onSubmit={saveUnified} className="space-y-6">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#2D1E18]">IPS (Intrusion Prevention System)</h3>
              <label className="flex items-center gap-2 text-xs text-[#5C4339]">
                <input
                  type="checkbox"
                  checked={unified.ips.enabled}
                  onChange={(e) =>
                    setUnified({ ...unified, ips: { ...unified.ips, enabled: e.target.checked } })
                  }
                  className="accent-[#E39A7B]"
                />
                Enabled
              </label>
            </div>
            <p className="text-xs text-[#6E5045]">
              Detects port scans, brute-force bursts, and known exploit signatures in real time.
            </p>
            <div>
              <label className="mb-1 block text-xs text-[#6E5045]">IPS Sensitivity</label>
              <select
                value={unified.ips.sensitivity}
                onChange={(e) =>
                  setUnified({ ...unified, ips: { ...unified.ips, sensitivity: e.target.value } })
                }
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-2 text-xs text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none"
              >
                <option value="low">Low (Minimal false positives)</option>
                <option value="balanced">Balanced (Recommended)</option>
                <option value="high">High (Aggressive prevention)</option>
              </select>
            </div>
          </div>

          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#2D1E18]">VPN Access Policy</h3>
              <label className="flex items-center gap-2 text-xs text-[#5C4339]">
                <input
                  type="checkbox"
                  checked={unified.vpn.enabled}
                  onChange={(e) =>
                    setUnified({ ...unified, vpn: { ...unified.vpn, enabled: e.target.checked } })
                  }
                  className="accent-[#E39A7B]"
                />
                Enabled
              </label>
            </div>
            <p className="text-xs text-[#6E5045]">
              Secures remote admin tunnels and internal network access with Zero-Trust policies.
            </p>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="mb-1 block text-[#6E5045]">VPN Subnet</label>
                <input
                  value={unified.vpn.subnet}
                  onChange={(e) =>
                    setUnified({ ...unified, vpn: { ...unified.vpn, subnet: e.target.value } })
                  }
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-2 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none"
                />
              </div>
              <label className="mt-5 flex items-center gap-2 text-[#5C4339]">
                <input
                  type="checkbox"
                  checked={unified.vpn.require_mfa}
                  onChange={(e) =>
                    setUnified({ ...unified, vpn: { ...unified.vpn, require_mfa: e.target.checked } })
                  }
                  className="accent-[#E39A7B]"
                />
                Require MFA on VPN
              </label>
            </div>
          </div>

          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#2D1E18]">DNS Shield</h3>
              <label className="flex items-center gap-2 text-xs text-[#5C4339]">
                <input
                  type="checkbox"
                  checked={unified.dns_shield.enabled}
                  onChange={(e) =>
                    setUnified({
                      ...unified,
                      dns_shield: { ...unified.dns_shield, enabled: e.target.checked },
                    })
                  }
                  className="accent-[#E39A7B]"
                />
                Enabled
              </label>
            </div>
            <label className="flex items-center gap-2 text-xs text-[#5C4339]">
              <input
                type="checkbox"
                checked={unified.dns_shield.doh_enabled}
                onChange={(e) =>
                  setUnified({
                    ...unified,
                    dns_shield: { ...unified.dns_shield, doh_enabled: e.target.checked },
                  })
                }
                className="accent-[#E39A7B]"
              />
              Encrypted DNS-over-HTTPS (DoH) Policy
            </label>
            <div className="text-xs">
              <label className="mb-1 block text-[#6E5045]">Blocked Domains (comma-separated)</label>
              <input
                value={blockedDomainsText}
                onChange={(e) => setBlockedDomainsText(e.target.value)}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-2 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none"
              />
            </div>
            <div className="flex gap-2 pt-1 text-xs">
              <input
                value={dnsQuery}
                onChange={(e) => setDnsQuery(e.target.value)}
                placeholder="Test domain..."
                className="flex-1 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none"
              />
              <button
                type="button"
                onClick={testDns}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60"
              >
                Test DNS
              </button>
            </div>
            {dnsResult && (
              <p className={`text-xs font-medium ${dnsResult.action === 'blocked' ? 'text-[#7A1E17]' : 'text-[#5C3D0E]'}`}>
                {dnsResult.domain}: <strong>{dnsResult.action.toUpperCase()}</strong> — {dnsResult.reason}
              </p>
            )}
          </div>

          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#2D1E18]">Applications & Offline Operations</h3>
              <label className="flex items-center gap-2 text-xs text-[#9E4F30] font-medium">
                <input
                  type="checkbox"
                  checked={unified.offline_mode_enabled}
                  onChange={(e) =>
                    setUnified({ ...unified, offline_mode_enabled: e.target.checked })
                  }
                  className="accent-[#E39A7B]"
                />
                Strict Offline Mode
              </label>
            </div>
            <p className="text-xs text-[#6E5045]">
              Protected Applications: {unified.applications.protected_apps} / {unified.applications.total_apps} active.
            </p>
            <div className="space-y-1.5 text-xs">
              {(offlineStatus?.components || []).map((c) => (
                <div key={c.name} className="flex items-center justify-between rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 px-3 py-1.5">
                  <span className="text-[#5C4339]">{c.name}</span>
                  <span className="font-medium text-[#5C3D0E]">{c.detail}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            className="rounded-xl bg-[#E39A7B] px-5 py-2.5 text-xs font-semibold text-[#2D1E18] hover:bg-[#d78665]"
          >
            Save Unified Security Configuration
          </button>
        </div>
      </form>
    </div>
  );
}
