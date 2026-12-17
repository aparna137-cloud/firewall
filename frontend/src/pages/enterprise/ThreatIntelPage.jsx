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
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold text-[#2D1E18]">Threat Intelligence & IP Reputation</h2>
            <p className="text-[#6E5045]">
              Evidence-based indicator reputation for Organization: <strong className="text-[#2D1E18]">{data?.organization_name}</strong>. Normal connection appearances are never labeled malicious without rule/attack evidence.
            </p>
          </div>
          <div className="flex gap-2">
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search IP or reason..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
            <select value={repFilter} onChange={(e) => setRepFilter(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
              <option value="all">All Reputations</option>
              {['Malicious', 'Suspicious', 'Blocklisted', 'Allowlisted', 'Neutral / Observed'].map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
          </div>
        </div>
        {msg && <p className="rounded-xl border border-[#DBB06B] bg-[#DBB06B]/20 px-3 py-1.5 text-[#5C3D0E] font-medium">{msg}</p>}
        {err && <p className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3 py-1.5 text-[#7A1E17]">{err}</p>}
      </div>

      {/* Blocklist / Allowlist Policy Controls */}
      {canManage && (
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-3">
          <h3 className="text-sm font-semibold text-[#2D1E18]">Manage Blocklist & Allowlist (Confirmation Required)</h3>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
            <input value={ipInput} onChange={(e) => setIpInput(e.target.value)} placeholder="IP Address (e.g. 203.0.113.50)" className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
            <input value={reasonInput} onChange={(e) => setReasonInput(e.target.value)} placeholder="Evidence / Policy Reason (required)" className="sm:col-span-2 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
            <div className="flex gap-2">
              <button
                type="button"
                disabled={!ipInput.trim() || reasonInput.trim().length < 3}
                onClick={() => setConfirmModal({ type: 'block', ip: ipInput.trim(), reason: reasonInput.trim(), title: `Block IP ${ipInput.trim()}?`, message: `Are you sure you want to add ${ipInput.trim()} to the organization blocklist? Reason: ${reasonInput.trim()}` })}
                className="flex-1 rounded-xl bg-[#FFB5AB] px-3 py-1.5 font-semibold text-[#5B1711] hover:bg-[#f79d91] disabled:opacity-50"
              >
                Block IP
              </button>
              <button
                type="button"
                disabled={!ipInput.trim() || reasonInput.trim().length < 3}
                onClick={() => setConfirmModal({ type: 'allow', ip: ipInput.trim(), reason: reasonInput.trim(), title: `Allowlist IP ${ipInput.trim()}?`, message: `Add ${ipInput.trim()} as trusted allowlisted infrastructure?` })}
                className="flex-1 rounded-xl bg-[#DBB06B] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#cfa057] disabled:opacity-50"
              >
                Allowlist IP
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Indicators Table */}
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] shadow-sm overflow-x-auto">
        <table className="w-full text-left">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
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
          <tbody className="divide-y divide-[#F1DEC9]">
            {(data?.indicators || []).map((ind) => (
              <tr key={ind.indicator} className="hover:bg-[#FFD3AC]/15">
                <td className="px-3 py-2.5 font-mono font-semibold text-[#7A3519]">
                  {ind.indicator}
                  {ind.is_private && <span className="ml-1.5 text-[10px] text-[#8B6A5C]">(Local/Private)</span>}
                </td>
                <td className="px-3 py-2.5 font-semibold text-[#2D1E18]">{ind.reputation}</td>
                <td className="px-3 py-2.5 text-[#5C4339]">{Math.round(ind.confidence * 100)}%</td>
                <td className="px-3 py-2.5 max-w-sm">
                  <p className="text-[#2D1E18]">{ind.reason}</p>
                  <p className="text-[11px] text-[#8B6A5C]">Source: {ind.provider} · Retrieved {formatIST(ind.retrieved_at)}</p>
                </td>
                <td className="px-3 py-2.5 text-[#5C4339]">{ind.total_events} ({ind.confirmed_attacks} / {ind.suspicious_events})</td>
                <td className="px-3 py-2.5 whitespace-nowrap text-[#8B6A5C]">{formatIST(ind.last_seen)}</td>
                <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                  <button type="button" onClick={() => runLookup(ind.indicator)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 text-[#7A3519] font-medium hover:bg-[#FFD3AC]/60">Lookup</button>
                  {canManage && !ind.is_blocklisted && !ind.is_private && (
                    <button
                      type="button"
                      onClick={() => setConfirmModal({ type: 'block', ip: ind.indicator, reason: ind.reason, title: `Block ${ind.indicator}?`, message: `Confirm blocking ${ind.indicator}. Evidence: ${ind.reason}` })}
                      className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-2.5 py-1 text-[#7A1E17] font-medium hover:bg-[#FFB5AB]/60"
                    >
                      Block
                    </button>
                  )}
                  {canManage && ind.is_blocklisted && (
                    <button
                      type="button"
                      onClick={() => setConfirmModal({ type: 'unblock', ip: ind.indicator, title: `Unblock ${ind.indicator}?`, message: `Remove ${ind.indicator} from organization blocklist?` })}
                      className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/50 px-2.5 py-1 text-[#7A3519] font-medium hover:bg-[#FFD3AC]/80"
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
        <div className="rounded-2xl border border-[#E39A7B] bg-[#FFD3AC]/20 p-4 shadow-sm space-y-2">
          <div className="flex justify-between">
            <h4 className="font-semibold text-[#2D1E18]">External Provider Lookup: {lookupResult.ip}</h4>
            <button type="button" onClick={() => setLookupResult(null)} className="text-[#8B6A5C] hover:text-[#2D1E18]">Close</button>
          </div>
          {(lookupResult.provider_results || []).map((r, i) => (
            <p key={i} className="text-[#5C4339]">
              <strong className="text-[#2D1E18]">{r.provider}:</strong> {r.reputation} ({Math.round((r.confidence || 0) * 100)}%) — {r.detail}
            </p>
          ))}
        </div>
      )}

      {/* Providers & Suspicious Domains */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-3">
          <h3 className="text-sm font-semibold text-[#2D1E18]">Threat Intelligence Providers (Optional Integrations)</h3>
          {(data?.providers || []).map((p) => (
            <div key={p.provider_key} className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-[#2D1E18]">{p.display_name}</span>
                <span className={p.enabled ? 'font-medium text-[#5C3D0E]' : 'text-[#8B6A5C]'}>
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
                    className="flex-1 rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none"
                  />
                  <button type="button" onClick={() => saveProvider(p)} className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60">
                    {p.enabled ? 'Disable / Update' : 'Enable Provider'}
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-3">
          <h3 className="text-sm font-semibold text-[#2D1E18]">Suspicious / Policy-Blocked Domains ({(data?.suspicious_domains || []).length})</h3>
          <div className="max-h-60 overflow-y-auto space-y-1.5">
            {(data?.suspicious_domains || []).map((d) => (
              <div key={d.domain} className="flex items-center justify-between rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 px-3 py-2">
                <div>
                  <p className="font-mono font-medium text-[#7A3519]">{d.domain}</p>
                  <p className="text-[11px] text-[#8B6A5C]">{d.reputation} · {d.provider}</p>
                </div>
                <span className="font-bold text-[#2D1E18]">{d.event_count} hits</span>
              </div>
            ))}
            {!(data?.suspicious_domains || []).length && <p className="text-[#967568]">No suspicious domains recorded.</p>}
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
