import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function SettingsPage({ firewallMode, onModeChange }) {
  const [config, setConfig] = useState(null);
  const [rules, setRules] = useState([]);
  const [recommendations, setRecommendations] = useState([]);
  const [allowlistText, setAllowlistText] = useState('');
  const [blocklistText, setBlocklistText] = useState('');
  const [blockedPortsText, setBlockedPortsText] = useState('');
  const [newRule, setNewRule] = useState({
    rule_code: '',
    name: '',
    category: 'Custom',
    pattern: '',
    target_field: 'any',
    severity: 'high',
    description: '',
  });
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadAll = async () => {
    const [fw, recs] = await Promise.all([
      apiRequest('/api/firewall/settings'),
      apiRequest('/api/recommendations'),
    ]);
    setConfig(fw.config);
    setRules(fw.rules || []);
    setAllowlistText((fw.config.ip_allowlist || []).join(', '));
    setBlocklistText((fw.config.ip_blocklist || []).join(', '));
    setBlockedPortsText((fw.config.blocked_ports || []).join(', '));
    setRecommendations(recs.recommendations || []);
    if (onModeChange) onModeChange(fw.config.mode);
  };

  useEffect(() => {
    loadAll().catch(() => {});
  }, [firewallMode]);

  const saveSettings = async (e) => {
    e.preventDefault();
    setError('');
    setMessage('');
    try {
      const payload = {
        mode: config.mode,
        rate_limit_requests: Number(config.rate_limit_requests),
        rate_limit_window_seconds: Number(config.rate_limit_window_seconds),
        ip_block_duration_seconds: Number(config.ip_block_duration_seconds),
        ip_allowlist: allowlistText.split(',').map((s) => s.trim()).filter(Boolean),
        ip_blocklist: blocklistText.split(',').map((s) => s.trim()).filter(Boolean),
        blocked_ports: blockedPortsText
          .split(',')
          .map((s) => parseInt(s.trim(), 10))
          .filter((n) => !Number.isNaN(n) && n >= 1 && n <= 65535),
        ml_sensitivity: Number(config.ml_sensitivity),
        auto_response_enabled: Boolean(config.auto_response_enabled),
        auto_ban_high_risk_ips: Boolean(config.auto_ban_high_risk_ips),
      };
      const res = await apiRequest('/api/firewall/settings', { method: 'PUT', body: payload });
      setConfig(res.config);
      if (onModeChange) onModeChange(res.config.mode);
      setMessage('Firewall configuration saved.');
    } catch (err) {
      setError(err.message);
    }
  };

  const toggleRule = async (rule) => {
    await apiRequest(`/api/firewall/rules/${rule.id}`, {
      method: 'PATCH',
      body: { enabled: !rule.enabled },
    });
    await loadAll();
  };

  const addCustomRule = async (e) => {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/firewall/rules', { method: 'POST', body: newRule });
      setNewRule({
        rule_code: '',
        name: '',
        category: 'Custom',
        pattern: '',
        target_field: 'any',
        severity: 'high',
        description: '',
      });
      setMessage('Custom security rule added.');
      await loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const deleteCustomRule = async (id) => {
    await apiRequest(`/api/firewall/rules/${id}`, { method: 'DELETE' });
    await loadAll();
  };

  const decideRec = async (id, decision) => {
    await apiRequest(`/api/recommendations/${id}/decision`, {
      method: 'POST',
      body: { decision },
    });
    await loadAll();
  };

  if (!config) return <p className="text-sm text-[#6E5045]">Loading firewall settings...</p>;

  return (
    <div className="space-y-6">
      {message && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-4 py-2 text-xs font-medium text-[#5C3D0E]">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-4 py-2 text-xs font-medium text-[#7A1E17]">
          {error}
        </div>
      )}

      <form onSubmit={saveSettings} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold text-[#2D1E18]">Protection Mode, Rate Limits &amp; IP Restrictions</h3>
          <button
            type="submit"
            className="rounded-xl bg-[#E39A7B] px-4 py-2 text-xs font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer"
          >
            Save Settings
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">Firewall Mode</label>
            <select
              value={config.mode}
              onChange={(e) => setConfig({ ...config, mode: e.target.value })}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            >
              <option value="blocking">Blocking Mode (Enforce)</option>
              <option value="monitoring">Monitoring Mode (Log Only)</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">Rate Limit (Req / Window)</label>
            <input
              type="number"
              value={config.rate_limit_requests}
              onChange={(e) => setConfig({ ...config, rate_limit_requests: e.target.value })}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
          </div>
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">Window (Seconds)</label>
            <input
              type="number"
              value={config.rate_limit_window_seconds}
              onChange={(e) => setConfig({ ...config, rate_limit_window_seconds: e.target.value })}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
          </div>
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">ML Anomaly Sensitivity ({config.ml_sensitivity})</label>
            <input
              type="range"
              min="0.2"
              max="0.95"
              step="0.05"
              value={config.ml_sensitivity}
              onChange={(e) => setConfig({ ...config, ml_sensitivity: e.target.value })}
              className="mt-2 w-full accent-[#E39A7B]"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">IP Allowlist (comma-separated)</label>
            <input
              value={allowlistText}
              onChange={(e) => setAllowlistText(e.target.value)}
              placeholder="10.0.0.1, 192.168.1.50"
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
          </div>
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">IP / Domain Blocklist (comma-separated)</label>
            <input
              value={blocklistText}
              onChange={(e) => setBlocklistText(e.target.value)}
              placeholder="203.0.113.42, google.com"
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
          </div>
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">Blocked Ports (comma-separated)</label>
            <input
              value={blockedPortsText}
              onChange={(e) => setBlockedPortsText(e.target.value)}
              placeholder="22, 3389, 9000"
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 px-4 py-3 text-xs">
          <label className="flex items-center gap-2.5 text-[#2D1E18] cursor-pointer">
            <input
              type="checkbox"
              checked={Boolean(config.auto_ban_high_risk_ips)}
              onChange={(e) => setConfig({ ...config, auto_ban_high_risk_ips: e.target.checked })}
              className="h-4 w-4 rounded"
            />
            <span>
              <strong>Auto-Ban High-Risk IPs Without Admin Approval</strong>
              <span className="ml-2 text-[#6E5045]">
                (When checked, critical attacker IPs are added to the IP Blocklist automatically; when unchecked, they wait in the Admin Approval queue below.)
              </span>
            </span>
          </label>
        </div>
      </form>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm">
        <h3 className="mb-3 text-sm font-bold text-[#2D1E18]">
          Automated Response Recommendations (Requires Admin Approval)
        </h3>
        <div className="space-y-2.5 text-xs">
          {recommendations.map((rec) => (
            <div
              key={rec.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-3.5"
            >
              <div>
                <p className="font-bold text-[#2D1E18]">{rec.title}</p>
                <p className="mt-0.5 text-[#6E5045]">{rec.reason}</p>
              </div>
              <div className="flex items-center gap-2">
                {rec.status === 'pending' ? (
                  <>
                    <button
                      type="button"
                      onClick={() => decideRec(rec.id, 'approve')}
                      className="rounded-xl bg-[#E39A7B] px-3 py-1.5 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer"
                    >
                      Approve &amp; Enforce
                    </button>
                    <button
                      type="button"
                      onClick={() => decideRec(rec.id, 'reject')}
                      className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 text-[#6E5045] hover:bg-[#FAF0E6] cursor-pointer"
                    >
                      Reject
                    </button>
                  </>
                ) : (
                  <span
                    className={`rounded-full px-3 py-1 font-semibold uppercase ${
                      rec.status === 'auto_enforced'
                        ? 'bg-[#FFD3AC]/60 text-[#6E4523]'
                        : rec.status === 'approved'
                        ? 'bg-[#FFF6E5] text-[#5C3D0E]'
                        : 'bg-[#FAF0E6] text-[#7C5C4E]'
                    }`}
                  >
                    {rec.status === 'auto_enforced' ? 'Auto-Enforced' : rec.status}
                  </span>
                )}
              </div>
            </div>
          ))}
          {!recommendations.length && (
            <p className="text-[#967568]">No automated rule recommendations queued.</p>
          )}
        </div>
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-4 shadow-sm">
        <h3 className="text-sm font-bold text-[#2D1E18]">OWASP CRS &amp; Custom Security Rules</h3>

        <form onSubmit={addCustomRule} className="grid grid-cols-1 gap-2.5 md:grid-cols-6 text-xs">
          <input
            required
            value={newRule.rule_code}
            onChange={(e) => setNewRule({ ...newRule, rule_code: e.target.value })}
            placeholder="Code (CUST-101)"
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
          />
          <input
            required
            value={newRule.name}
            onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
            placeholder="Rule Name"
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
          />
          <input
            required
            value={newRule.category}
            onChange={(e) => setNewRule({ ...newRule, category: e.target.value })}
            placeholder="Category (SSRF)"
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
          />
          <input
            required
            value={newRule.pattern}
            onChange={(e) => setNewRule({ ...newRule, pattern: e.target.value })}
            placeholder="Regex Pattern"
            className="md:col-span-2 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] font-mono"
          />
          <button
            type="submit"
            className="rounded-xl bg-[#E39A7B] px-3 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer"
          >
            Add Custom Rule
          </button>
        </form>

        <div className="divide-y divide-[#F3DFCE] text-xs">
          {rules.map((r) => (
            <div key={r.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
              <div>
                <p className="font-bold text-[#2D1E18]">
                  {r.rule_code} — {r.name}{' '}
                  <span className="ml-1 rounded-full bg-[#FFD3AC]/50 px-2 py-0.5 text-[10px] font-semibold text-[#6E4523]">
                    {r.is_custom ? 'Custom' : 'OWASP CRS'}
                  </span>
                </p>
                <p className="mt-0.5 text-[#7C5C4E]">
                  Category: {r.category} · Severity: {r.severity}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => toggleRule(r)}
                  className={`rounded-xl px-3 py-1 font-semibold cursor-pointer ${
                    r.enabled
                      ? 'bg-[#FFF6E5] text-[#5C3D0E] border border-[#DBB06B]'
                      : 'bg-[#FAF0E6] text-[#8B6A5C] border border-[#E6CBB3]'
                  }`}
                >
                  {r.enabled ? 'Enabled' : 'Disabled'}
                </button>
                {r.is_custom && (
                  <button
                    type="button"
                    onClick={() => deleteCustomRule(r.id)}
                    className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-2.5 py-1 font-semibold text-[#7A1E17] hover:bg-[#FFB5AB]/60 cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
