import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { StatCard } from '../components/StatCard';
import { TrafficChart } from '../components/TrafficChart';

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

export function DashboardPage({ onModeChange }) {
  const [summary, setSummary] = useState(null);
  const [sim, setSim] = useState(PRESETS.sqli);
  const [simResult, setSimResult] = useState(null);
  const [running, setRunning] = useState(false);

  const loadSummary = async () => {
    const data = await apiRequest('/api/dashboard/summary');
    setSummary(data);
    if (onModeChange) onModeChange(data.firewall_mode);
  };

  useEffect(() => {
    loadSummary().catch(() => {});
  }, []);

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
    } finally {
      setRunning(false);
    }
  };

  const kpis = summary?.kpis || {};

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Protected Websites"
          value={kpis.protected_websites ?? 0}
          subtitle={`${kpis.total_websites ?? 0} total configured`}
          accent="indigo"
        />
        <StatCard
          title="Attacks Detected"
          value={kpis.total_attacks_detected ?? 0}
          subtitle={`${kpis.pending_recommendations ?? 0} pending admin approvals`}
          accent="amber"
        />
        <StatCard
          title="Blocked Requests"
          value={kpis.blocked_requests ?? 0}
          subtitle="WAF rules + rate limits"
          accent="rose"
        />
        <StatCard
          title="Allowed Requests"
          value={kpis.allowed_requests ?? 0}
          subtitle="Verified legitimate traffic"
          accent="emerald"
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Security Activity (Last 7 Days)</h3>
            <span className="text-xs text-slate-400">Deployment: {summary?.deployment_mode || 'self-hosted'}</span>
          </div>
          <TrafficChart data={summary?.activity_series || []} height={200} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-4 text-sm font-semibold text-white">Attack Breakdown</h3>
          {summary?.attack_breakdown?.length ? (
            <div className="space-y-3">
              {summary.attack_breakdown.map((item) => (
                <div key={item.type} className="flex items-center justify-between text-sm">
                  <span className="text-slate-300">{item.type}</span>
                  <span className="rounded-md bg-slate-800 px-2.5 py-0.5 text-xs font-semibold text-indigo-300">
                    {item.count}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-slate-500">No attacks recorded yet.</p>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 text-sm font-semibold text-white">Recent Security Alerts</h3>
          <div className="space-y-2.5">
            {(summary?.recent_alerts || []).map((alert) => (
              <div
                key={alert.id}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <p className="font-semibold text-slate-200">
                    {alert.attack_type} · <span className="text-slate-400">{alert.source_ip}</span>
                  </p>
                  <p className="mt-0.5 text-slate-400">
                    {alert.website_domain} → {alert.method} {alert.endpoint}
                  </p>
                </div>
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
            <div className="mt-3 rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white">
                  Action: <span className="uppercase text-indigo-300">{simResult.action_taken}</span>
                </span>
                <span className="text-slate-400">
                  Risk: {simResult.threat_intel?.risk_score} ({simResult.threat_intel?.risk_level}) · ML:{' '}
                  {simResult.threat_intel?.ml_anomaly_score}
                </span>
              </div>
              <p className="mt-1 text-slate-400">
                Attack Type: {simResult.attack_type}
                {simResult.recommendation_created_id ? ' · New admin approval recommendation queued!' : ''}
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
