import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function SettingsPage({ onModeChange }) {
  const [config, setConfig] = useState(null);
  const [rules, setRules] = useState([]);
  const [recommendations, setRecommendations] = useState([]);
  const [allowlistText, setAllowlistText] = useState('');
  const [blocklistText, setBlocklistText] = useState('');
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
    setRecommendations(recs.recommendations || []);
    if (onModeChange) onModeChange(fw.config.mode);
  };

  useEffect(() => {
    loadAll().catch(() => {});
  }, []);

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
        ml_sensitivity: Number(config.ml_sensitivity),
        auto_response_enabled: Boolean(config.auto_response_enabled),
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

  if (!config) return <p className="text-sm text-slate-400">Loading firewall settings...</p>;

  return (
    <div className="space-y-6">
      {message && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      <form onSubmit={saveSettings} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">Protection Mode, Rate Limits & IP Restrictions</h3>
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
          >
            Save Settings
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
          <div>
            <label className="mb-1 block text-slate-400">Firewall Mode</label>
            <select
              value={config.mode}
              onChange={(e) => setConfig({ ...config, mode: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            >
              <option value="blocking">Blocking Mode (Enforce)</option>
              <option value="monitoring">Monitoring Mode (Log Only)</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-slate-400">Rate Limit (Req / Window)</label>
            <input
              type="number"
              value={config.rate_limit_requests}
              onChange={(e) => setConfig({ ...config, rate_limit_requests: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-slate-400">Window (Seconds)</label>
            <input
              type="number"
              value={config.rate_limit_window_seconds}
              onChange={(e) => setConfig({ ...config, rate_limit_window_seconds: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-slate-400">ML Anomaly Sensitivity ({config.ml_sensitivity})</label>
            <input
              type="range"
              min="0.2"
              max="0.95"
              step="0.05"
              value={config.ml_sensitivity}
              onChange={(e) => setConfig({ ...config, ml_sensitivity: e.target.value })}
              className="mt-2 w-full"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
          <div>
            <label className="mb-1 block text-slate-400">IP Allowlist (comma-separated)</label>
            <input
              value={allowlistText}
              onChange={(e) => setAllowlistText(e.target.value)}
              placeholder="10.0.0.1, 192.168.1.50"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-slate-400">IP Blocklist (comma-separated)</label>
            <input
              value={blocklistText}
              onChange={(e) => setBlocklistText(e.target.value)}
              placeholder="203.0.113.42"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
          </div>
        </div>
      </form>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-3 text-sm font-semibold text-white">
          Automated Response Recommendations (Requires Admin Approval)
        </h3>
        <div className="space-y-2.5 text-xs">
          {recommendations.map((rec) => (
            <div
              key={rec.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3.5"
            >
              <div>
                <p className="font-semibold text-white">{rec.title}</p>
                <p className="mt-0.5 text-slate-400">{rec.reason}</p>
              </div>
              <div className="flex items-center gap-2">
                {rec.status === 'pending' ? (
                  <>
                    <button
                      onClick={() => decideRec(rec.id, 'approve')}
                      className="rounded-md bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                    >
                      Approve & Enforce
                    </button>
                    <button
                      onClick={() => decideRec(rec.id, 'reject')}
                      className="rounded-md border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800"
                    >
                      Reject
                    </button>
                  </>
                ) : (
                  <span className="rounded-full bg-slate-800 px-3 py-1 uppercase text-slate-300">
                    {rec.status}
                  </span>
                )}
              </div>
            </div>
          ))}
          {!recommendations.length && (
            <p className="text-slate-500">No automated rule recommendations queued.</p>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <h3 className="text-sm font-semibold text-white">OWASP CRS & Custom Security Rules</h3>

        <form onSubmit={addCustomRule} className="grid grid-cols-1 gap-2.5 md:grid-cols-6 text-xs">
          <input
            required
            value={newRule.rule_code}
            onChange={(e) => setNewRule({ ...newRule, rule_code: e.target.value })}
            placeholder="Code (CUST-101)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
          />
          <input
            required
            value={newRule.name}
            onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
            placeholder="Rule Name"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
          />
          <input
            required
            value={newRule.category}
            onChange={(e) => setNewRule({ ...newRule, category: e.target.value })}
            placeholder="Category (SSRF)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
          />
          <input
            required
            value={newRule.pattern}
            onChange={(e) => setNewRule({ ...newRule, pattern: e.target.value })}
            placeholder="Regex Pattern"
            className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white font-mono"
          />
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-3 py-2 font-semibold text-white hover:bg-indigo-500"
          >
            Add Custom Rule
          </button>
        </form>

        <div className="divide-y divide-slate-800 text-xs">
          {rules.map((r) => (
            <div key={r.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
              <div>
                <p className="font-semibold text-white">
                  {r.rule_code} — {r.name}{' '}
                  <span className="ml-1 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                    {r.is_custom ? 'Custom' : 'OWASP CRS'}
                  </span>
                </p>
                <p className="mt-0.5 text-slate-400">
                  Category: {r.category} · Severity: {r.severity}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => toggleRule(r)}
                  className={`rounded-md px-3 py-1 font-medium ${
                    r.enabled
                      ? 'bg-emerald-500/15 text-emerald-300'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {r.enabled ? 'Enabled' : 'Disabled'}
                </button>
                {r.is_custom && (
                  <button
                    onClick={() => deleteCustomRule(r.id)}
                    className="rounded-md border border-rose-500/30 px-2.5 py-1 text-rose-300 hover:bg-rose-500/10"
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
