import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { formatIST } from '../../utils/time';
import { ConfirmActionModal } from '../../components/enterprise/Common';

export function ThreatIntelPage() {
  const { user } = useAuth();
  const canManage = (user?.permissions || []).includes('manage_firewall') || ['admin', 'super_admin'].includes(user?.role);

  const [data, setData] = useState(null);
  const [search, setSearch] = useState('');
  const [repFilter, setRepFilter] = useState('all');
  const [ipInput, setIpInput] = useState('');
  const [reasonInput, setReasonInput] = useState('');
  const [confirmModal, setConfirmModal] = useState(null);
  const [lookupResult, setLookupResult] = useState(null);
  const [providerKeyInputs, setProviderKeyInputs] = useState({});
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const load = async () => {
    const params = new URLSearchParams({ search, reputation: repFilter });
    const res = await apiRequest(`/api/threat-intel?${params.toString()}`);
    setData(res);
  };

  useEffect(() => {
    load().catch((e) => setErr(e.message));
  }, [search, repFilter]);

  const executeConfirm = async () => {
    if (!confirmModal) return;
    setErr('');
    setMsg('');
    try {
      if (confirmModal.type === 'block') {
        await apiRequest('/api/threat-intel/blocklist', {
          method: 'POST',
          body: { ip: confirmModal.ip, reason: confirmModal.reason, confirm: true },
        });
        setMsg(`Blocked IP ${confirmModal.ip} with audit trail.`);
      } else if (confirmModal.type === 'allow') {
        await apiRequest('/api/threat-intel/allowlist', {
          method: 'POST',
          body: { ip: confirmModal.ip, reason: confirmModal.reason, confirm: true },
        });
        setMsg(`Allowlisted IP ${confirmModal.ip}.`);
      } else if (confirmModal.type === 'unblock') {
        await apiRequest(`/api/threat-intel/blocklist/${encodeURIComponent(confirmModal.ip)}`, { method: 'DELETE' });
        setMsg(`Removed ${confirmModal.ip} from blocklist.`);
      }
      setIpInput('');
      setReasonInput('');
      await load();
    } catch (e) {
      setErr(e.message);
    } finally {
      setConfirmModal(null);
    }
  };

  const runLookup = async (ip) => {
    setErr('');
    const res = await apiRequest(`/api/threat-intel/lookup/${encodeURIComponent(ip)}`, { method: 'POST' });
    setLookupResult(res);
  };

  const saveProvider = async (p) => {
    await apiRequest(`/api/threat-intel/providers/${p.provider_key}`, {
      method: 'POST',
      body: { enabled: !p.enabled, api_key: providerKeyInputs[p.provider_key] || '' },
    });
    await load();
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold text-white">Threat Intelligence & IP Reputation</h2>
            <p className="text-slate-400">
              Evidence-based indicator reputation for Organization: <strong className="text-slate-200">{data?.organization_name}</strong>. Normal connection appearances are never labeled malicious without rule/attack evidence.
            </p>
          </div>
          <div className="flex gap-2">
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search IP or reason..." className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
            <select value={repFilter} onChange={(e) => setRepFilter(e.target.value)} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
              <option value="all">All Reputations</option>
              {['Malicious', 'Suspicious', 'Blocklisted', 'Allowlisted', 'Neutral / Observed'].map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
          </div>
        </div>
        {msg && <p className="rounded border border-emerald-700/60 bg-emerald-950/40 px-3 py-1.5 text-emerald-300">{msg}</p>}
        {err && <p className="rounded border border-rose-700/60 bg-rose-950/40 px-3 py-1.5 text-rose-300">{err}</p>}
      </div>

      {/* Blocklist / Allowlist Policy Controls */}
      {canManage && (
        <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Manage Blocklist & Allowlist (Confirmation Required)</h3>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
            <input value={ipInput} onChange={(e) => setIpInput(e.target.value)} placeholder="IP Address (e.g. 203.0.113.50)" className="rounded border border-slate-700 bg-[#090f1d] px-3 py-1.5 text-slate-200" />
            <input value={reasonInput} onChange={(e) => setReasonInput(e.target.value)} placeholder="Evidence / Policy Reason (required)" className="sm:col-span-2 rounded border border-slate-700 bg-[#090f1d] px-3 py-1.5 text-slate-200" />
            <div className="flex gap-2">
              <button
                type="button"
                disabled={!ipInput.trim() || reasonInput.trim().length < 3}
                onClick={() => setConfirmModal({ type: 'block', ip: ipInput.trim(), reason: reasonInput.trim(), title: `Block IP ${ipInput.trim()}?`, message: `Are you sure you want to add ${ipInput.trim()} to the organization blocklist? Reason: ${reasonInput.trim()}` })}
                className="flex-1 rounded bg-rose-600 px-3 py-1.5 font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
              >
                Block IP
              </button>
              <button
                type="button"
                disabled={!ipInput.trim() || reasonInput.trim().length < 3}
                onClick={() => setConfirmModal({ type: 'allow', ip: ipInput.trim(), reason: reasonInput.trim(), title: `Allowlist IP ${ipInput.trim()}?`, message: `Add ${ipInput.trim()} as trusted allowlisted infrastructure?` })}
                className="flex-1 rounded bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                Allowlist IP
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Indicators Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
        <table className="w-full text-left">
          <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
            <tr>
              <th className="px-3 py-2.5">IP Indicator</th>
              <th className="px-3 py-2.5">Reputation</th>
              <th className="px-3 py-2.5">Confidence</th>
              <th className="px-3 py-2.5">Provider & Evidence</th>
              <th className="px-3 py-2.5">Events (Confirmed / Susp)</th>
              <th className="px-3 py-2.5">First / Last Seen</th>
              <th className="px-3 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {(data?.indicators || []).map((ind) => (
              <tr key={ind.indicator} className="hover:bg-slate-800/30">
                <td className="px-3 py-2.5 font-mono font-semibold text-sky-300">
                  {ind.indicator}
                  {ind.is_private && <span className="ml-1.5 text-[10px] text-slate-400">(Local/Private)</span>}
                </td>
                <td className="px-3 py-2.5 font-semibold text-white">{ind.reputation}</td>
                <td className="px-3 py-2.5 text-slate-300">{Math.round(ind.confidence * 100)}%</td>
                <td className="px-3 py-2.5 max-w-sm">
                  <p className="text-slate-200">{ind.reason}</p>
                  <p className="text-[11px] text-slate-400">Source: {ind.provider} · Retrieved {formatIST(ind.retrieved_at)}</p>
                </td>
                <td className="px-3 py-2.5 text-slate-300">{ind.total_events} ({ind.confirmed_attacks} / {ind.suspicious_events})</td>
                <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatIST(ind.last_seen)}</td>
                <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                  <button type="button" onClick={() => runLookup(ind.indicator)} className="rounded border border-slate-700 px-2 py-1 text-sky-300 hover:bg-slate-800">Lookup</button>
                  {canManage && !ind.is_blocklisted && !ind.is_private && (
                    <button
                      type="button"
                      onClick={() => setConfirmModal({ type: 'block', ip: ind.indicator, reason: ind.reason, title: `Block ${ind.indicator}?`, message: `Confirm blocking ${ind.indicator}. Evidence: ${ind.reason}` })}
                      className="rounded border border-rose-700/60 px-2 py-1 text-rose-300 hover:bg-rose-950/40"
                    >
                      Block
                    </button>
                  )}
                  {canManage && ind.is_blocklisted && (
                    <button
                      type="button"
                      onClick={() => setConfirmModal({ type: 'unblock', ip: ind.indicator, title: `Unblock ${ind.indicator}?`, message: `Remove ${ind.indicator} from organization blocklist?` })}
                      className="rounded border border-amber-700/60 px-2 py-1 text-amber-300 hover:bg-amber-950/40"
                    >
                      Unblock
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {lookupResult && (
        <div className="rounded-lg border border-sky-700/50 bg-[#0d1526] p-4 space-y-2">
          <div className="flex justify-between">
            <h4 className="font-semibold text-white">External Provider Lookup: {lookupResult.ip}</h4>
            <button type="button" onClick={() => setLookupResult(null)} className="text-slate-400 hover:text-white">Close</button>
          </div>
          {(lookupResult.provider_results || []).map((r, i) => (
            <p key={i} className="text-slate-300">
              <strong>{r.provider}:</strong> {r.reputation} ({Math.round((r.confidence || 0) * 100)}%) — {r.detail}
            </p>
          ))}
        </div>
      )}

      {/* Providers & Suspicious Domains */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Threat Intelligence Providers (Optional Integrations)</h3>
          {(data?.providers || []).map((p) => (
            <div key={p.provider_key} className="rounded border border-slate-800 bg-[#090f1d] p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white">{p.display_name}</span>
                <span className={p.enabled ? 'text-emerald-300' : 'text-slate-400'}>
                  {p.enabled ? (p.api_configured ? 'Enabled & Configured' : 'Enabled (Key Required)') : 'Disabled'}
                </span>
              </div>
              {canManage && p.provider_key !== 'local_evidence' && (
                <div className="flex gap-2">
                  <input
                    type="password"
                    value={providerKeyInputs[p.provider_key] || ''}
                    onChange={(e) => setProviderKeyInputs((prev) => ({ ...prev, [p.provider_key]: e.target.value }))}
                    placeholder="Optional API Key..."
                    className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-200"
                  />
                  <button type="button" onClick={() => saveProvider(p)} className="rounded border border-slate-700 px-3 py-1 text-slate-200 hover:bg-slate-800">
                    {p.enabled ? 'Disable / Update' : 'Enable Provider'}
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Suspicious / Policy-Blocked Domains ({(data?.suspicious_domains || []).length})</h3>
          <div className="max-h-60 overflow-y-auto space-y-1.5">
            {(data?.suspicious_domains || []).map((d) => (
              <div key={d.domain} className="flex items-center justify-between rounded border border-slate-800 bg-[#090f1d] px-3 py-2">
                <div>
                  <p className="font-mono text-sky-300">{d.domain}</p>
                  <p className="text-[11px] text-slate-400">{d.reputation} · {d.provider}</p>
                </div>
                <span className="font-bold text-white">{d.event_count} hits</span>
              </div>
            ))}
            {!(data?.suspicious_domains || []).length && <p className="text-slate-500">No suspicious domains recorded.</p>}
          </div>
        </div>
      </div>

      <ConfirmActionModal
        open={Boolean(confirmModal)}
        title={confirmModal?.title || ''}
        message={confirmModal?.message || ''}
        danger={confirmModal?.type !== 'allow'}
        onConfirm={executeConfirm}
        onCancel={() => setConfirmModal(null)}
      />
    </div>
  );
}
