import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { formatIST } from '../utils/time';

export function WebsitesPage() {
  const [websites, setWebsites] = useState([]);
  const [name, setName] = useState('');
  const [domain, setDomain] = useState('');
  const [originUrl, setOriginUrl] = useState('https://');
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

  const handleDomainChange = (val) => {
    setDomain(val);
    const trimmed = val.trim();
    if ((trimmed.startsWith('http://') || trimmed.startsWith('https://')) && originUrl === 'https://') {
      try {
        const u = new URL(trimmed);
        setOriginUrl(`${u.protocol}//${u.host}`);
      } catch {
        // ignore partial URL while typing
      }
    } else if (trimmed && !trimmed.includes(' ') && originUrl === 'https://') {
      setOriginUrl(`https://${trimmed.replace(/\/.*$/, '')}`);
    }
  };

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

  const handleAdd = async (e) => {
    e.preventDefault();
    setError('');
    try {
      let cleanDomain = domain.trim().toLowerCase();
      if (cleanDomain.startsWith('http://') || cleanDomain.startsWith('https://')) {
        try {
          cleanDomain = new URL(cleanDomain).host;
        } catch {
          cleanDomain = cleanDomain.replace(/^https?:\/\//, '').split('/')[0];
        }
      }
      await apiRequest('/api/websites', {
        method: 'POST',
        body: { name, domain: cleanDomain, origin_url: originUrl, protection_enabled: true },
      });
      setName('');
      setDomain('');
      setOriginUrl('https://');
      await load();
    } catch (err) {
      setError(err.message);
    }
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
      <form
        onSubmit={handleAdd}
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3"
      >
        <div>
          <h3 className="text-sm font-semibold text-white">Add Website (Local Server, Vercel, or External URL)</h3>
          <p className="mt-1 text-xs text-slate-400">
            Add any website URL (e.g. <span className="font-mono text-slate-300">myapp.vercel.app</span> or{' '}
            <span className="font-mono text-slate-300">example.com</span>). Use <strong>Scan</strong> to audit its security headers, or open it via its <strong>WAF Proxy Link (:8080/proxy/ID)</strong> so SentinelWAF inspects all traffic.
          </p>
        </div>
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Site Name (e.g. My Vercel App)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <input
            required
            value={domain}
            onChange={(e) => handleDomainChange(e.target.value)}
            placeholder="Domain or URL (e.g. myapp.vercel.app)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <input
            required
            value={originUrl}
            onChange={(e) => setOriginUrl(e.target.value)}
            placeholder="Origin (https://myapp.vercel.app)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
          >
            Add Website
          </button>
        </div>
      </form>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="flex items-center justify-between border-b border-slate-800 bg-slate-950/40 px-4 py-2.5 text-xs text-slate-400">
          <span>Click any row to view per-website traffic, security scan findings, and live logs.</span>
        </div>
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase text-slate-400">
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
          <tbody className="divide-y divide-slate-800">
            {websites.map((site) => {
              const isSelected = selectedSiteId === site.id;
              const proxyUrl = `${gatewayBase}/proxy/${site.id}/`;
              return (
                <tr
                  key={site.id}
                  onClick={() => selectSite(site.id)}
                  className={`cursor-pointer transition ${
                    isSelected ? 'bg-indigo-950/40' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div>
                        <p className="font-medium text-white">{site.name}</p>
                        <p className="text-xs text-slate-400">{site.domain}</p>
                      </div>
                      <span className="ml-1 text-[11px] text-indigo-400">
                        {isSelected ? '▲' : '▼'}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <p className="font-mono text-slate-300">{site.origin_url}</p>
                    <a
                      href={proxyUrl}
                      target="_blank"
                      rel="noreferrer"
                      onClick={(e) => e.stopPropagation()}
                      className="mt-0.5 inline-block font-mono text-[11px] text-indigo-400 hover:underline"
                    >
                      Open via WAF: {proxyUrl}
                    </a>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                        site.protection_enabled
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-slate-700 text-slate-300'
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
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : site.last_scan_score >= 60
                            ? 'bg-amber-500/15 text-amber-300'
                            : 'bg-rose-500/15 text-rose-300'
                        }`}
                      >
                        {site.last_scan_score}/100
                      </span>
                    ) : (
                      <span className="text-slate-500">Not scanned</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs font-semibold text-emerald-300">
                    {site.allowed_count ?? 0}
                  </td>
                  <td className="px-4 py-3 text-xs font-semibold text-rose-300">
                    {site.blocked_count ?? 0}
                  </td>
                  <td className="px-4 py-3 text-right text-xs space-x-1.5 whitespace-nowrap">
                    <button
                      onClick={(e) => scanSite(e, site.id)}
                      disabled={scanningId === site.id}
                      className="rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-cyan-200 hover:bg-cyan-500/20"
                    >
                      {scanningId === site.id ? 'Scanning...' : 'Scan'}
                    </button>
                    <button
                      onClick={(e) => toggleProtection(e, site)}
                      className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                    >
                      {site.protection_enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button
                      onClick={(e) => updateOrigin(e, site)}
                      className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                    >
                      Edit
                    </button>
                    <button
                      onClick={(e) => removeWebsite(e, site.id)}
                      className="rounded-md border border-rose-500/30 px-2.5 py-1 text-rose-300 hover:bg-rose-500/10"
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              );
            })}
            {!websites.length && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No websites configured yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selectedSiteId && (
        <div className="rounded-xl border border-indigo-500/40 bg-slate-900/90 p-5 shadow-lg space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
            <div>
              <h3 className="text-base font-semibold text-white">
                {siteDetails?.website?.name || 'Website'} — Per-Website Traffic & Security View
              </h3>
              <p className="text-xs text-slate-400">
                Domain: <span className="font-mono text-indigo-300">{siteDetails?.website?.domain}</span> ·
                Origin: <span className="font-mono text-slate-300">{siteDetails?.website?.origin_url}</span>
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs">
              <button
                onClick={(e) => scanSite(e, selectedSiteId)}
                disabled={scanningId === selectedSiteId}
                className="rounded-lg bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500"
              >
                {scanningId === selectedSiteId ? 'Scanning...' : 'Scan Website Now'}
              </button>
              <button
                onClick={() => loadSiteDetails(selectedSiteId)}
                className="rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-1.5 font-medium text-indigo-300 hover:bg-indigo-500/20"
              >
                {detailsLoading ? 'Refreshing...' : 'Refresh'}
              </button>
              <button
                onClick={() => {
                  setSelectedSiteId(null);
                  setSiteDetails(null);
                  setScanReport(null);
                }}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800"
              >
                Close
              </button>
            </div>
          </div>

          {activeScan && activeScan.score !== undefined && (
            <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/20 p-4 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-white">Website Security Posture Scan:</span>
                  <span className="rounded-full bg-cyan-500/20 px-2.5 py-0.5 font-bold text-cyan-200">
                    {activeScan.score}/100 (Grade {activeScan.grade})
                  </span>
                </div>
                <span className="text-slate-400">
                  {activeScan.reachable
                    ? `HTTP ${activeScan.status_code} · ${activeScan.latency_ms} ms`
                    : 'Unreachable'}
                </span>
              </div>
              {activeScan.findings?.length ? (
                <ul className="space-y-1 text-slate-300">
                  {activeScan.findings.map((f, idx) => (
                    <li key={idx}>
                      <span className="uppercase font-semibold text-amber-300">[{f.severity}]</span>{' '}
                      <strong>{f.title}:</strong> {f.detail}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-emerald-300">All checked HTTPS and browser security headers are configured properly!</p>
              )}
            </div>
          )}

          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <p className="text-slate-400 uppercase">Total Requests</p>
              <p className="mt-2 text-2xl font-bold text-white">{summary.total_requests ?? 0}</p>
            </div>
            <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/20 p-4">
              <p className="text-emerald-300 uppercase">Allowed Traffic</p>
              <p className="mt-2 text-2xl font-bold text-emerald-300">{summary.allowed_requests ?? 0}</p>
            </div>
            <div className="rounded-xl border border-rose-500/25 bg-rose-950/20 p-4">
              <p className="text-rose-300 uppercase">Blocked Attacks</p>
              <p className="mt-2 text-2xl font-bold text-rose-300">{summary.blocked_requests ?? 0}</p>
            </div>
            <div className="rounded-xl border border-indigo-500/25 bg-indigo-950/20 p-4">
              <p className="text-indigo-300 uppercase">Block Rate</p>
              <p className="mt-2 text-2xl font-bold text-indigo-300">{summary.block_rate_percent ?? 0}%</p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Top Attack Types on This Website
              </h4>
              {topAttacks.length ? (
                <div className="space-y-3 text-xs">
                  {topAttacks.map((item) => {
                    const widthPct = Math.max(10, Math.round((item.count / maxAttackCount) * 100));
                    return (
                      <div key={item.attack_type} className="space-y-1">
                        <div className="flex justify-between">
                          <span className="text-slate-200">{item.attack_type}</span>
                          <span className="font-semibold text-rose-300">{item.count}</span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                          <div
                            className="h-full rounded-full bg-rose-500"
                            style={{ width: `${widthPct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="text-xs text-slate-500">No attacks recorded on this website yet.</p>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 lg:col-span-2 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Recent Logs for {siteDetails?.website?.domain}
              </h4>

              {explainedAlert && (
                <div className="rounded-lg border border-indigo-500/40 bg-indigo-950/30 p-3 text-xs space-y-1">
                  <div className="flex justify-between">
                    <strong className="text-white">{explainedAlert.headline}</strong>
                    <button onClick={() => setExplainedAlert(null)} className="text-slate-400 hover:text-white">
                      ✕
                    </button>
                  </div>
                  <p className="text-slate-200">{explainedAlert.simple_summary}</p>
                  <p className="text-emerald-300">{explainedAlert.what_firewall_did}</p>
                  <p className="text-indigo-200">Tip: {explainedAlert.next_step}</p>
                </div>
              )}

              <div className="overflow-x-auto max-h-72 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400 uppercase sticky top-0 bg-slate-950">
                    <tr>
                      <th className="py-2 pr-3">Time (IST)</th>
                      <th className="py-2 pr-3">Traffic / Attack</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2 pr-3">Endpoint</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2 text-right">AI</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {(siteDetails?.recent_events || []).map((ev) => {
                      const isLegit = ev.attack_type === 'None' && ev.action_taken === 'allowed';
                      return (
                        <tr key={ev.id}>
                          <td className="py-2 pr-3 whitespace-nowrap text-slate-400">
                            {formatIST(ev.created_at)}
                          </td>
                          <td className="py-2 pr-3 font-medium">
                            {isLegit ? (
                              <span className="text-emerald-300">Legitimate Traffic</span>
                            ) : (
                              <span className="text-white">
                                {ev.attack_type}
                                {ev.matched_rule ? ` (${ev.matched_rule})` : ''}
                              </span>
                            )}
                          </td>
                          <td className="py-2 pr-3 font-mono text-slate-300">{ev.source_ip}</td>
                          <td className="py-2 pr-3 font-mono text-slate-400 max-w-[180px] truncate">
                            {ev.method} {ev.endpoint}
                          </td>
                          <td className="py-2 pr-3">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                                ev.action_taken === 'blocked' || ev.action_taken === 'rate_limited'
                                  ? 'bg-rose-500/15 text-rose-300'
                                  : ev.action_taken === 'monitored'
                                  ? 'bg-amber-500/15 text-amber-300'
                                  : 'bg-emerald-500/15 text-emerald-300'
                              }`}
                            >
                              {ev.action_taken}
                            </span>
                          </td>
                          <td className="py-2 text-right">
                            <button
                              onClick={() => explainEvent(ev.id)}
                              className="rounded border border-indigo-500/30 px-2 py-0.5 text-[10px] text-indigo-300 hover:bg-indigo-500/15"
                            >
                              Explain
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                    {!siteDetails?.recent_events?.length && (
                      <tr>
                        <td colSpan={6} className="py-5 text-center text-slate-500">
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
