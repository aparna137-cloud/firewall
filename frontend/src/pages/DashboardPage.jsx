import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { StatCard } from '../components/StatCard';
import { TrafficChart } from '../components/TrafficChart';
import { formatIST } from '../utils/time';

const PRESETS = {
  normal: {
    label: 'Normal Traffic',
    website_domain: 'shop.example.com',
    source_ip: '198.51.100.25',
    method: 'GET',
    endpoint: '/products',
    query: 'category=electronics&page=1',
    body: '',
  },
  sqli: {
    label: 'SQL Injection',
    website_domain: 'shop.example.com',
    source_ip: '203.0.113.88',
    method: 'POST',
    endpoint: '/login',
    query: "user=admin' OR '1'='1",
    body: 'password=SecretTestPass123',
  },
  xss: {
    label: 'XSS Attack',
    website_domain: 'shop.example.com',
    source_ip: '192.0.2.45',
    method: 'POST',
    endpoint: '/comments',
    query: '',
    body: '<script>alert(document.cookie)</script>',
  },
  rce: {
    label: 'RCE Probe',
    website_domain: 'shop.example.com',
    source_ip: '198.51.100.77',
    method: 'GET',
    endpoint: '/api/ping',
    query: 'host=127.0.0.1;cat /etc/passwd',
    body: '',
  },
};

export function DashboardPage({ firewallMode, onModeChange, onOfflineChange, onNavigate }) {
  const [summary, setSummary] = useState(null);
  const [sim, setSim] = useState(PRESETS.sqli);
  const [simResult, setSimResult] = useState(null);
  const [running, setRunning] = useState(false);
  const [oneClickMsg, setOneClickMsg] = useState('');
  const [aiQuestion, setAiQuestion] = useState('');
  const [aiAnswer, setAiAnswer] = useState('');
  const [explainedAlert, setExplainedAlert] = useState(null);

  // Drill-down detail panel state when clicking any of the 4 KPI cards
  const [selectedCard, setSelectedCard] = useState(null); // 'websites' | 'attacks' | 'blocked' | 'allowed' | null
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailData, setDetailData] = useState({ websites: [], events: [], recommendations: [] });

  const loadSummary = async () => {
    const data = await apiRequest('/api/dashboard/summary');
    setSummary(data);
    if (onModeChange) onModeChange(data.firewall_mode);
  };

  const loadCardDetails = async (cardKey) => {
    setDetailLoading(true);
    try {
      if (cardKey === 'websites') {
        const res = await apiRequest('/api/websites');
        setDetailData((prev) => ({ ...prev, websites: res.websites || [] }));
      } else if (cardKey === 'attacks') {
        const [evRes, recRes] = await Promise.all([
          apiRequest('/api/events?limit=100'),
          apiRequest('/api/recommendations'),
        ]);
        const attackEvents = (evRes.events || []).filter(
          (e) => e.attack_type !== 'None' || e.action_taken !== 'allowed'
        );
        setDetailData((prev) => ({
          ...prev,
          events: attackEvents,
          recommendations: (recRes.recommendations || []).filter((r) => r.status === 'pending'),
        }));
      } else if (cardKey === 'blocked') {
        const evRes = await apiRequest('/api/events?limit=100');
        const blockedEvents = (evRes.events || []).filter(
          (e) => e.action_taken === 'blocked' || e.action_taken === 'rate_limited'
        );
        setDetailData((prev) => ({ ...prev, events: blockedEvents }));
      } else if (cardKey === 'allowed') {
        const evRes = await apiRequest('/api/events?action_taken=allowed&limit=100');
        setDetailData((prev) => ({ ...prev, events: evRes.events || [] }));
      }
    } finally {
      setDetailLoading(false);
    }
  };

  const handleCardClick = async (cardKey) => {
    if (selectedCard === cardKey) {
      setSelectedCard(null);
      return;
    }
    setSelectedCard(cardKey);
    await loadCardDetails(cardKey);
  };

  const toggleSiteProtection = async (site) => {
    await apiRequest(`/api/websites/${site.id}`, {
      method: 'PUT',
      body: { protection_enabled: !site.protection_enabled },
    });
    await Promise.all([loadSummary(), loadCardDetails('websites')]);
  };

  useEffect(() => {
    loadSummary().catch(() => {});
    const timer = setInterval(() => {
      loadSummary().catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [firewallMode]);

  const enableOneClickSecurity = async () => {
    const res = await apiRequest('/api/firewall/one-click-secure', {
      method: 'POST',
      body: { preset: 'essential' },
    });
    setOneClickMsg(res.summary);
    await loadSummary();
    if (selectedCard) await loadCardDetails(selectedCard);
  };

  const askAi = async (e) => {
    e.preventDefault();
    if (!aiQuestion.trim()) return;
    const res = await apiRequest('/api/ai/ask', {
      method: 'POST',
      body: { question: aiQuestion },
    });
    setAiAnswer(res.answer);
  };

  const explainAlert = async (alertId) => {
    const res = await apiRequest(`/api/ai/explain/${alertId}`);
    setExplainedAlert(res.explanation);
  };

  const runInspection = async (e) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await apiRequest('/api/waf/inspect', {
        method: 'POST',
        body: {
          website_domain: sim.website_domain,
          source_ip: sim.source_ip,
          method: sim.method,
          endpoint: sim.endpoint,
          query: sim.query,
          body: sim.body,
        },
      });
      setSimResult(res);
      await loadSummary();
      if (selectedCard) await loadCardDetails(selectedCard);
    } finally {
      setRunning(false);
    }
  };

  const kpis = summary?.kpis || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-indigo-500/30 bg-indigo-950/25 p-5">
        <div>
          <h3 className="text-sm font-semibold text-white">One-Click Security</h3>
          <p className="mt-1 text-xs text-slate-300">
            Automatically configure Blocking Mode, OWASP CRS rules, safe rate limits, and website protection in one click.
          </p>
          {oneClickMsg && <p className="mt-2 text-xs text-emerald-300">{oneClickMsg}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={enableOneClickSecurity}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
          >
            One-Click Secure Now
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Protected Websites"
          value={kpis.protected_websites ?? 0}
          subtitle={`${kpis.total_websites ?? 0} total configured`}
          accent="indigo"
          active={selectedCard === 'websites'}
          onClick={() => handleCardClick('websites')}
        />
        <StatCard
          title="Attacks Detected"
          value={kpis.total_attacks_detected ?? 0}
          subtitle={`${kpis.pending_recommendations ?? 0} pending admin approvals`}
          accent="amber"
          active={selectedCard === 'attacks'}
          onClick={() => handleCardClick('attacks')}
        />
        <StatCard
          title="Blocked Requests"
          value={kpis.blocked_requests ?? 0}
          subtitle="WAF rules + rate limits"
          accent="rose"
          active={selectedCard === 'blocked'}
          onClick={() => handleCardClick('blocked')}
        />
        <StatCard
          title="Allowed Requests"
          value={kpis.allowed_requests ?? 0}
          subtitle="Verified legitimate traffic"
          accent="emerald"
          active={selectedCard === 'allowed'}
          onClick={() => handleCardClick('allowed')}
        />
      </div>

      {selectedCard && (
        <div className="rounded-xl border border-indigo-500/40 bg-slate-900/90 p-5 shadow-lg space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div>
              <h3 className="text-sm font-semibold text-white">
                {selectedCard === 'websites' && 'Protected Websites — Full Details'}
                {selectedCard === 'attacks' && 'Attacks Detected & Pending Approvals — Full Details'}
                {selectedCard === 'blocked' && 'Blocked & Rate-Limited Requests — Full Details'}
                {selectedCard === 'allowed' && 'Allowed Legitimate Requests — Full Details'}
              </h3>
              <p className="text-xs text-slate-400">
                Live breakdown from your SentinelWAF database.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs">
              {onNavigate && (
                <button
                  onClick={() =>
                    onNavigate(selectedCard === 'websites' ? 'websites' : 'attacks')
                  }
                  className="rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-1.5 font-medium text-indigo-300 hover:bg-indigo-500/20"
                >
                  {selectedCard === 'websites' ? 'Open Website Manager →' : 'Open Full Attack Monitoring →'}
                </button>
              )}
              <button
                onClick={() => setSelectedCard(null)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800"
              >
                Close
              </button>
            </div>
          </div>

          {detailLoading ? (
            <p className="text-xs text-slate-400">Loading details...</p>
          ) : selectedCard === 'websites' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 uppercase">
                  <tr>
                    <th className="py-2 pr-4">Name</th>
                    <th className="py-2 pr-4">Domain</th>
                    <th className="py-2 pr-4">Origin Server</th>
                    <th className="py-2 pr-4">Status</th>
                    <th className="py-2 pr-4">Blocked</th>
                    <th className="py-2 pr-4">Total Events</th>
                    <th className="py-2 text-right">Quick Toggle</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {detailData.websites.map((site) => (
                    <tr key={site.id}>
                      <td className="py-2.5 pr-4 font-semibold text-white">{site.name}</td>
                      <td className="py-2.5 pr-4 font-mono text-indigo-300">{site.domain}</td>
                      <td className="py-2.5 pr-4 font-mono text-slate-300">{site.origin_url}</td>
                      <td className="py-2.5 pr-4">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                            site.protection_enabled
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : 'bg-slate-700 text-slate-300'
                          }`}
                        >
                          {site.protection_enabled ? 'Protected' : 'Paused'}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4 text-rose-300 font-semibold">{site.blocked_count ?? 0}</td>
                      <td className="py-2.5 pr-4 text-slate-300">{site.total_events ?? 0}</td>
                      <td className="py-2.5 text-right">
                        <button
                          onClick={() => toggleSiteProtection(site)}
                          className="rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                        >
                          {site.protection_enabled ? 'Disable' : 'Enable'}
                        </button>
                      </td>
                    </tr>
                  ))}
                  {!detailData.websites.length && (
                    <tr>
                      <td colSpan={7} className="py-4 text-center text-slate-500">
                        No websites configured yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="space-y-4">
              {selectedCard === 'attacks' && detailData.recommendations.length > 0 && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-amber-200">
                      {detailData.recommendations.length} Pending Admin Approval(s)
                    </span>
                    {onNavigate && (
                      <button
                        onClick={() => onNavigate('settings')}
                        className="rounded bg-amber-600 px-2.5 py-1 font-semibold text-white hover:bg-amber-500"
                      >
                        Review in Firewall Settings →
                      </button>
                    )}
                  </div>
                  <ul className="mt-2 space-y-1 text-amber-100/90">
                    {detailData.recommendations.map((r) => (
                      <li key={r.id}>• {r.title} — {r.reason}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="overflow-x-auto max-h-80 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400 uppercase sticky top-0 bg-slate-900">
                    <tr>
                      <th className="py-2 pr-3">Time</th>
                      <th className="py-2 pr-3">Attack Type / Rule</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2 pr-3">Website</th>
                      <th className="py-2 pr-3">Endpoint</th>
                      <th className="py-2 pr-3">Risk</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2 text-right">AI Explain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {detailData.events.map((ev) => (
                      <tr key={ev.id}>
                        <td className="py-2 pr-3 whitespace-nowrap text-slate-400">{formatIST(ev.created_at)}</td>
                        <td className="py-2 pr-3 font-medium text-white">
                          {ev.attack_type}
                          {ev.matched_rule ? ` (${ev.matched_rule})` : ''}
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{ev.source_ip}</td>
                        <td className="py-2 pr-3 text-slate-300">{ev.website_domain}</td>
                        <td className="py-2 pr-3 font-mono text-slate-400 max-w-[220px] truncate">
                          {ev.method} {ev.endpoint}
                        </td>
                        <td className="py-2 pr-3 uppercase text-slate-200">
                          {ev.risk_level} ({ev.risk_score})
                        </td>
                        <td className="py-2 pr-3">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase ${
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
                            onClick={() => explainAlert(ev.id)}
                            className="rounded border border-indigo-500/30 px-2 py-0.5 text-[11px] text-indigo-300 hover:bg-indigo-500/15"
                          >
                            Explain
                          </button>
                        </td>
                      </tr>
                    ))}
                    {!detailData.events.length && (
                      <tr>
                        <td colSpan={8} className="py-4 text-center text-slate-500">
                          No matching records yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Security Activity (Last 7 Days)</h3>
            <span className="text-xs text-slate-400">Deployment: {summary?.deployment_mode || 'self-hosted'}</span>
          </div>
          <TrafficChart data={summary?.activity_series || []} height={200} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">AI Security Assistant (Offline)</h3>
          <p className="text-xs text-slate-400">
            Ask any security question in plain English — no external internet needed.
          </p>
          <form onSubmit={askAi} className="flex gap-2 text-xs">
            <input
              value={aiQuestion}
              onChange={(e) => setAiQuestion(e.target.value)}
              placeholder="e.g. Am I safe from SQL injection?"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
            <button type="submit" className="rounded-lg bg-indigo-600 px-3 py-2 font-semibold text-white">
              Ask
            </button>
          </form>
          {aiAnswer && (
            <div className="whitespace-pre-line rounded-lg border border-indigo-500/30 bg-indigo-950/30 p-3 text-sm leading-6 text-slate-200">
              {aiAnswer}
            </div>
          )}
          <div className="pt-2 border-t border-slate-800 space-y-1.5 text-xs">
            <p className="font-medium text-slate-300">Top Attack Types</p>
            {(summary?.attack_breakdown || []).slice(0, 4).map((item) => (
              <div key={item.type} className="flex justify-between text-slate-400">
                <span>{item.type}</span>
                <span className="text-indigo-300 font-semibold">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Recent Security Alerts</h3>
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
          <div className="space-y-2.5">
            {(summary?.recent_alerts || []).map((alert) => (
              <div
                key={alert.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <p className="font-semibold text-slate-200">
                    {alert.attack_type} · <span className="text-slate-400">{alert.source_ip}</span>
                  </p>
                  <p className="mt-0.5 text-slate-400">
                    {alert.website_domain} → {alert.method} {alert.endpoint}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => explainAlert(alert.id)}
                    className="rounded border border-indigo-500/30 px-2 py-0.5 text-[11px] text-indigo-300 hover:bg-indigo-500/15"
                  >
                    Explain
                  </button>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                      alert.action_taken === 'blocked' || alert.action_taken === 'rate_limited'
                        ? 'bg-rose-500/15 text-rose-300'
                        : 'bg-amber-500/15 text-amber-300'
                    }`}
                  >
                    {alert.action_taken}
                  </span>
                </div>
              </div>
            ))}
            {!summary?.recent_alerts?.length && (
              <p className="text-sm text-slate-500">No recent alerts.</p>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Live WAF & ML Inspection Simulator</h3>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(PRESETS).map(([key, preset]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSim(preset)}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:border-indigo-500"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={runInspection} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <input
                value={sim.website_domain}
                onChange={(e) => setSim({ ...sim, website_domain: e.target.value })}
                placeholder="Website domain"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
              />
              <input
                value={sim.source_ip}
                onChange={(e) => setSim({ ...sim, source_ip: e.target.value })}
                placeholder="Source IP"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <select
                value={sim.method}
                onChange={(e) => setSim({ ...sim, method: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
              >
                <option>GET</option>
                <option>POST</option>
                <option>PUT</option>
                <option>DELETE</option>
                <option>TRACE</option>
              </select>
              <input
                value={sim.endpoint}
                onChange={(e) => setSim({ ...sim, endpoint: e.target.value })}
                placeholder="/endpoint"
                className="col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
              />
            </div>
            <input
              value={sim.query}
              onChange={(e) => setSim({ ...sim, query: e.target.value })}
              placeholder="Query string"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
            />
            <input
              value={sim.body}
              onChange={(e) => setSim({ ...sim, body: e.target.value })}
              placeholder="Request body"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
            />
            <button
              type="submit"
              disabled={running}
              className="w-full rounded-lg bg-indigo-600 py-2 font-semibold text-white hover:bg-indigo-500"
            >
              {running ? 'Inspecting...' : 'Send Through SentinelWAF'}
            </button>
          </form>

          {simResult && (
            <div
              className={`mt-3 rounded-lg border p-3 text-xs ${
                simResult.action_taken === 'blocked' || simResult.action_taken === 'rate_limited'
                  ? 'border-rose-500/50 bg-rose-950/40'
                  : simResult.action_taken === 'monitored'
                  ? 'border-amber-500/50 bg-amber-950/30'
                  : 'border-emerald-500/50 bg-emerald-950/30'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-bold text-white">
                  {simResult.action_taken === 'blocked' || simResult.action_taken === 'rate_limited' ? (
                    <span className="text-rose-300 uppercase">ATTACK {simResult.action_taken}</span>
                  ) : simResult.action_taken === 'monitored' ? (
                    <span className="text-amber-300 uppercase">THREAT MONITORED</span>
                  ) : (
                    <span className="text-emerald-300 uppercase">ALLOWED (SAFE)</span>
                  )}
                </span>
                <span className="text-slate-300">
                  Risk: {simResult.threat_intel?.risk_score} ({simResult.threat_intel?.risk_level}) · ML:{' '}
                  {simResult.threat_intel?.ml_anomaly_score}
                </span>
              </div>
              <p className="mt-1 text-slate-300">
                Attack Type: <strong>{simResult.attack_type}</strong>
                {simResult.recommendation_created_id ? ' · Automated response recorded!' : ''}
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
