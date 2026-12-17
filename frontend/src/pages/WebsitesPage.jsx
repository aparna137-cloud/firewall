import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { formatIST } from '../utils/time';

export function WebsitesPage() {
  const [websites, setWebsites] = useState([]);
  const [error, setError] = useState('');

  const [selectedSiteId, setSelectedSiteId] = useState(null);
  const [siteDetails, setSiteDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [explainedAlert, setExplainedAlert] = useState(null);
  const [scanningId, setScanningId] = useState(null);
  const [scanReport, setScanReport] = useState(null);

  const gatewayBase = `http://${typeof window !== 'undefined' ? window.location.hostname : 'localhost'}:8080`;

  const load = async () => {
    const res = await apiRequest('/api/websites');
    setWebsites(res.websites || []);
  };

  const loadSiteDetails = async (siteId) => {
    if (!siteId) return;
    setDetailsLoading(true);
    try {
      const res = await apiRequest(`/api/websites/${siteId}/details`);
      setSiteDetails(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setDetailsLoading(false);
    }
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  useEffect(() => {
    if (!selectedSiteId) return;
    const timer = setInterval(() => {
      load().catch(() => {});
      loadSiteDetails(selectedSiteId).catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [selectedSiteId]);

  const selectSite = async (siteId) => {
    setExplainedAlert(null);
    setScanReport(null);
    if (selectedSiteId === siteId) {
      setSelectedSiteId(null);
      setSiteDetails(null);
      return;
    }
    setSelectedSiteId(siteId);
    await loadSiteDetails(siteId);
  };

  const scanSite = async (e, siteId) => {
    if (e) e.stopPropagation();
    setError('');
    setScanningId(siteId);
    try {
      const res = await apiRequest(`/api/websites/${siteId}/scan`, { method: 'POST' });
      setScanReport(res.scan);
      setSelectedSiteId(siteId);
      await Promise.all([load(), loadSiteDetails(siteId)]);
    } catch (err) {
      setError(err.message);
    } finally {
      setScanningId(null);
    }
  };

  const toggleProtection = async (e, site) => {
    e.stopPropagation();
    await apiRequest(`/api/websites/${site.id}`, {
      method: 'PUT',
      body: { protection_enabled: !site.protection_enabled },
    });
    await load();
    if (selectedSiteId === site.id) await loadSiteDetails(site.id);
  };

  const updateOrigin = async (e, site) => {
    e.stopPropagation();
    const next = window.prompt('Update Origin Server URL:', site.origin_url);
    if (!next || next === site.origin_url) return;
    try {
      await apiRequest(`/api/websites/${site.id}`, {
        method: 'PUT',
        body: { origin_url: next },
      });
      await load();
      if (selectedSiteId === site.id) await loadSiteDetails(site.id);
    } catch (err) {
      setError(err.message);
    }
  };

  const removeWebsite = async (e, id) => {
    e.stopPropagation();
    await apiRequest(`/api/websites/${id}`, { method: 'DELETE' });
    if (selectedSiteId === id) {
      setSelectedSiteId(null);
      setSiteDetails(null);
      setScanReport(null);
    }
    await load();
  };

  const explainEvent = async (eventId) => {
    const res = await apiRequest(`/api/ai/explain/${eventId}`);
    setExplainedAlert(res.explanation);
  };

  const summary = siteDetails?.summary || {};
  const topAttacks = siteDetails?.top_attack_types || [];
  const maxAttackCount = Math.max(1, ...topAttacks.map((a) => a.count || 0));
  const activeScan = scanReport || (siteDetails?.website?.last_scan_json ? JSON.parse(siteDetails.website.last_scan_json || '{}') : null);

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3 py-2 text-xs text-[#7A1E17]">
          {error}
        </div>
      )}

      <div className="overflow-x-auto rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] shadow-sm">
        <div className="flex items-center justify-between border-b border-[#EED5BE] bg-[#FAF0E6]/60 px-4 py-2.5 text-xs text-[#6E5045]">
          <span>Click any row to view per-website traffic, security scan findings, and live logs.</span>
        </div>
        <table className="w-full text-left text-sm">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] text-xs uppercase text-[#6E5045]">
            <tr>
              <th className="px-4 py-3">Website</th>
              <th className="px-4 py-3">Origin & WAF Proxy</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Scan Score</th>
              <th className="px-4 py-3">Allowed</th>
              <th className="px-4 py-3">Blocked</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F1DEC9]">
            {websites.map((site) => {
              const isSelected = selectedSiteId === site.id;
              const proxyUrl = `${gatewayBase}/proxy/${site.id}/`;
              return (
                <tr
                  key={site.id}
                  onClick={() => selectSite(site.id)}
                  className={`cursor-pointer transition ${
                    isSelected ? 'bg-[#FFD3AC]/30' : 'hover:bg-[#FFD3AC]/15'
                  }`}
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div>
                        <p className="font-medium text-[#2D1E18]">{site.name}</p>
                        <p className="text-xs text-[#8B6A5C]">{site.domain}</p>
                      </div>
                      <span className="ml-1 text-[11px] text-[#9E4F30]">
                        {isSelected ? '▲' : '▼'}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <p className="font-mono text-[#5C4339]">{site.origin_url}</p>
                    <a
                      href={proxyUrl}
                      target="_blank"
                      rel="noreferrer"
                      onClick={(e) => e.stopPropagation()}
                      className="mt-0.5 inline-block font-mono text-[11px] text-[#9E4F30] hover:underline"
                    >
                      Open via WAF: {proxyUrl}
                    </a>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                        site.protection_enabled
                          ? 'bg-[#DBB06B]/25 text-[#5C3D0E]'
                          : 'bg-[#FAF0E6] text-[#8B6A5C]'
                      }`}
                    >
                      {site.protection_enabled ? 'Protected' : 'Paused'}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {site.last_scan_score != null ? (
                      <span
                        className={`rounded-full px-2.5 py-0.5 font-semibold ${
                          site.last_scan_score >= 80
                            ? 'bg-[#DBB06B]/25 text-[#5C3D0E]'
                            : site.last_scan_score >= 60
                            ? 'bg-[#FFD3AC]/60 text-[#7A3519]'
                            : 'bg-[#FFB5AB]/45 text-[#7A1E17]'
                        }`}
                      >
                        {site.last_scan_score}/100
                      </span>
                    ) : (
                      <span className="text-[#967568]">Not scanned</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs font-semibold text-[#5C3D0E]">
                    {site.allowed_count ?? 0}
                  </td>
                  <td className="px-4 py-3 text-xs font-semibold text-[#7A1E17]">
                    {site.blocked_count ?? 0}
                  </td>
                  <td className="px-4 py-3 text-right text-xs space-x-1.5 whitespace-nowrap">
                    <button
                      onClick={(e) => scanSite(e, site.id)}
                      disabled={scanningId === site.id}
                      className="rounded-lg border border-[#E39A7B] bg-[#FFD3AC]/40 px-2.5 py-1 text-[#7A3519] font-medium hover:bg-[#FFD3AC]/70"
                    >
                      {scanningId === site.id ? 'Scanning...' : 'Scan'}
                    </button>
                    <button
                      onClick={(e) => toggleProtection(e, site)}
                      className="rounded-lg border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/60"
                    >
                      {site.protection_enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button
                      onClick={(e) => updateOrigin(e, site)}
                      className="rounded-lg border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/60"
                    >
                      Edit
                    </button>
                    <button
                      onClick={(e) => removeWebsite(e, site.id)}
                      className="rounded-lg border border-[#E06D60] bg-[#FFB5AB]/30 px-2.5 py-1 text-[#7A1E17] hover:bg-[#FFB5AB]/60"
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              );
            })}
            {!websites.length && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-[#967568]">
                  No websites configured yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selectedSiteId && (
        <div className="rounded-2xl border border-[#E39A7B] bg-[#FFFDF9] p-5 shadow-md space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#EED5BE] pb-3">
            <div>
              <h3 className="text-base font-semibold text-[#2D1E18]">
                {siteDetails?.website?.name || 'Website'} — Per-Website Traffic & Security View
              </h3>
              <p className="text-xs text-[#6E5045]">
                Domain: <span className="font-mono text-[#9E4F30]">{siteDetails?.website?.domain}</span> ·
                Origin: <span className="font-mono text-[#5C4339]">{siteDetails?.website?.origin_url}</span>
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs">
              <button
                onClick={(e) => scanSite(e, selectedSiteId)}
                disabled={scanningId === selectedSiteId}
                className="rounded-xl bg-[#DBB06B] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#cfa057]"
              >
                {scanningId === selectedSiteId ? 'Scanning...' : 'Scan Website Now'}
              </button>
              <button
                onClick={() => loadSiteDetails(selectedSiteId)}
                className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/40 px-3 py-1.5 font-medium text-[#7A3519] hover:bg-[#FFD3AC]/70"
              >
                {detailsLoading ? 'Refreshing...' : 'Refresh'}
              </button>
              <button
                onClick={() => {
                  setSelectedSiteId(null);
                  setSiteDetails(null);
                  setScanReport(null);
                }}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#5C4339] hover:bg-[#FFD3AC]/60"
              >
                Close
              </button>
            </div>
          </div>

          {activeScan && activeScan.score !== undefined && (
            <div className="rounded-xl border border-[#DBB06B] bg-[#FFD3AC]/20 p-4 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-[#2D1E18]">Website Security Posture Scan:</span>
                  <span className="rounded-full bg-[#DBB06B]/30 px-2.5 py-0.5 font-bold text-[#5C3D0E]">
                    {activeScan.score}/100 (Grade {activeScan.grade})
                  </span>
                </div>
                <span className="text-[#8B6A5C]">
                  {activeScan.reachable
                    ? `HTTP ${activeScan.status_code} · ${activeScan.latency_ms} ms`
                    : 'Unreachable'}
                </span>
              </div>
              {activeScan.findings?.length ? (
                <ul className="space-y-1 text-[#5C4339]">
                  {activeScan.findings.map((f, idx) => (
                    <li key={idx}>
                      <span className="uppercase font-semibold text-[#7A3519]">[{f.severity}]</span>{' '}
                      <strong className="text-[#2D1E18]">{f.title}:</strong> {f.detail}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-[#5C3D0E] font-medium">All checked HTTPS and browser security headers are configured properly!</p>
              )}
            </div>
          )}

          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 text-xs">
            <div className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 p-4">
              <p className="text-[#6E5045] uppercase">Total Requests</p>
              <p className="mt-2 text-2xl font-bold text-[#2D1E18]">{summary.total_requests ?? 0}</p>
            </div>
            <div className="rounded-xl border border-[#DBB06B] bg-[#DBB06B]/15 p-4">
              <p className="text-[#5C3D0E] uppercase">Allowed Traffic</p>
              <p className="mt-2 text-2xl font-bold text-[#5C3D0E]">{summary.allowed_requests ?? 0}</p>
            </div>
            <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/25 p-4">
              <p className="text-[#7A1E17] uppercase">Blocked Attacks</p>
              <p className="mt-2 text-2xl font-bold text-[#7A1E17]">{summary.blocked_requests ?? 0}</p>
            </div>
            <div className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/35 p-4">
              <p className="text-[#7A3519] uppercase">Block Rate</p>
              <p className="mt-2 text-2xl font-bold text-[#7A3519]">{summary.block_rate_percent ?? 0}%</p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <div className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-4 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#6E5045]">
                Top Attack Types on This Website
              </h4>
              {topAttacks.length ? (
                <div className="space-y-3 text-xs">
                  {topAttacks.map((item) => {
                    const widthPct = Math.max(10, Math.round((item.count / maxAttackCount) * 100));
                    return (
                      <div key={item.attack_type} className="space-y-1">
                        <div className="flex justify-between">
                          <span className="text-[#2D1E18]">{item.attack_type}</span>
                          <span className="font-semibold text-[#7A1E17]">{item.count}</span>
                        </div>
                        <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#F1DEC9]">
                          <div
                            className="h-full rounded-full bg-[#E39A7B]"
                            style={{ width: `${widthPct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="text-xs text-[#967568]">No attacks recorded on this website yet.</p>
              )}
            </div>

            <div className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-4 lg:col-span-2 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#6E5045]">
                Recent Logs for {siteDetails?.website?.domain}
              </h4>

              {explainedAlert && (
                <div className="rounded-xl border border-[#E39A7B] bg-[#FFFDF9] p-3 text-xs space-y-1">
                  <div className="flex justify-between">
                    <strong className="text-[#2D1E18]">{explainedAlert.headline}</strong>
                    <button onClick={() => setExplainedAlert(null)} className="text-[#8B6A5C] hover:text-[#2D1E18]">
                      ✕
                    </button>
                  </div>
                  <p className="text-[#5C4339]">{explainedAlert.simple_summary}</p>
                  <p className="text-[#5C3D0E] font-medium">{explainedAlert.what_firewall_did}</p>
                  <p className="text-[#7A3519]">Tip: {explainedAlert.next_step}</p>
                </div>
              )}

              <div className="overflow-x-auto max-h-72 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#EED5BE] text-[#6E5045] uppercase sticky top-0 bg-[#FAF0E6]">
                    <tr>
                      <th className="py-2 pr-3">Time (IST)</th>
                      <th className="py-2 pr-3">Traffic / Attack</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2 pr-3">Endpoint</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2 text-right">AI</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F1DEC9]">
                    {(siteDetails?.recent_events || []).map((ev) => {
                      const isLegit = ev.attack_type === 'None' && ev.action_taken === 'allowed';
                      return (
                        <tr key={ev.id}>
                          <td className="py-2 pr-3 whitespace-nowrap text-[#8B6A5C]">
                            {formatIST(ev.created_at)}
                          </td>
                          <td className="py-2 pr-3 font-medium">
                            {isLegit ? (
                              <span className="text-[#5C3D0E]">Legitimate Traffic</span>
                            ) : (
                              <span className="text-[#2D1E18]">
                                {ev.attack_type}
                                {ev.matched_rule ? ` (${ev.matched_rule})` : ''}
                              </span>
                            )}
                          </td>
                          <td className="py-2 pr-3 font-mono text-[#5C4339]">{ev.source_ip}</td>
                          <td className="py-2 pr-3 font-mono text-[#6E5045] max-w-[180px] truncate">
                            {ev.method} {ev.endpoint}
                          </td>
                          <td className="py-2 pr-3">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                                ev.action_taken === 'blocked' || ev.action_taken === 'rate_limited'
                                  ? 'bg-[#FFB5AB]/45 text-[#7A1E17]'
                                  : ev.action_taken === 'monitored'
                                  ? 'bg-[#FFD3AC]/60 text-[#7A3519]'
                                  : 'bg-[#DBB06B]/25 text-[#5C3D0E]'
                              }`}
                            >
                              {ev.action_taken}
                            </span>
                          </td>
                          <td className="py-2 text-right">
                            <button
                              onClick={() => explainEvent(ev.id)}
                              className="rounded-lg border border-[#E39A7B] bg-[#FFD3AC]/40 px-2 py-0.5 text-[10px] font-medium text-[#7A3519] hover:bg-[#FFD3AC]/70"
                            >
                              Explain
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                    {!siteDetails?.recent_events?.length && (
                      <tr>
                        <td colSpan={6} className="py-5 text-center text-[#967568]">
                          No requests logged for this website yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
