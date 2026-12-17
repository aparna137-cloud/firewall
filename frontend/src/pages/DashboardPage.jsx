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

export function DashboardPage({ firewallMode, onModeChange, onNavigate }) {
  const [summary, setSummary] = useState(null);
  const [sim, setSim] = useState(PRESETS.sqli);
  const [simResult, setSimResult] = useState(null);
  const [running, setRunning] = useState(false);
  const [oneClickMsg, setOneClickMsg] = useState('');
  const [aiQuestion, setAiQuestion] = useState('');
  const [aiAnswer, setAiAnswer] = useState('');
  const [explainedAlert, setExplainedAlert] = useState(null);

  const [selectedCard, setSelectedCard] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailData, setDetailData] = useState({ events: [], recommendations: [] });

  const loadSummary = async () => {
    const data = await apiRequest('/api/dashboard/summary');
    setSummary(data);
    if (onModeChange) onModeChange(data.firewall_mode);
  };

  const loadCardDetails = async (cardKey) => {
    setDetailLoading(true);
    try {
      if (cardKey === 'attacks') {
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
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-[#FFD3AC] bg-gradient-to-r from-[#FFF7EE] to-[#FFF0ED] p-5 shadow-sm">
        <div>
          <h3 className="text-sm font-bold text-[#2D1E18]">One-Click Security</h3>
          <p className="mt-1 text-xs text-[#6E5045]">
            Automatically configure Blocking Mode, OWASP CRS rules, safe rate limits, and website protection in one click.
          </p>
          {oneClickMsg && <p className="mt-2 text-xs font-medium text-[#5C3D0E]">{oneClickMsg}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={enableOneClickSecurity}
            className="rounded-xl bg-[#E39A7B] px-4 py-2 text-xs font-bold text-[#2D1E18] hover:bg-[#d78665] transition cursor-pointer"
          >
            One-Click Secure Now
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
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
        <div className="rounded-2xl border border-[#FFD3AC] bg-[#FFFDF9] p-5 shadow-md space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#EED5BE] pb-3">
            <div>
              <h3 className="text-sm font-bold text-[#2D1E18]">
                {selectedCard === 'attacks' && 'Attacks Detected & Pending Approvals — Full Details'}
                {selectedCard === 'blocked' && 'Blocked & Rate-Limited Requests — Full Details'}
                {selectedCard === 'allowed' && 'Allowed Legitimate Requests — Full Details'}
              </h3>
              <p className="text-xs text-[#6E5045]">
                Live breakdown from your SentinelWAF database.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs">
              {onNavigate && (
                <button
                  type="button"
                  onClick={() => onNavigate('attacks-legacy')}
                  className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/40 px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]"
                >
                  Open Full Attack Monitoring →
                </button>
              )}
              <button
                type="button"
                onClick={() => setSelectedCard(null)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18]"
              >
                Close
              </button>
            </div>
          </div>

          {detailLoading ? (
            <p className="text-xs text-[#6E5045]">Loading details...</p>
          ) : (
            <div className="space-y-4">
              {selectedCard === 'attacks' && detailData.recommendations.length > 0 && (
                <div className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] p-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-[#5C3D0E]">
                      {detailData.recommendations.length} Pending Admin Approval(s)
                    </span>
                    {onNavigate && (
                      <button
                        type="button"
                        onClick={() => onNavigate('settings')}
                        className="rounded-xl bg-[#DBB06B] px-3 py-1 font-bold text-[#2D1E18]"
                      >
                        Review in Settings →
                      </button>
                    )}
                  </div>
                  <ul className="mt-2 space-y-1 text-[#6D4C12]">
                    {detailData.recommendations.map((r) => (
                      <li key={r.id}>• {r.title} — {r.reason}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="overflow-x-auto max-h-80 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#EED5BE] text-[#6E5045] uppercase sticky top-0 bg-[#FAF0E6]">
                    <tr>
                      <th className="py-2 pr-3 pl-2">Time</th>
                      <th className="py-2 pr-3">Attack Type / Rule</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2 pr-3">Website</th>
                      <th className="py-2 pr-3">Endpoint</th>
                      <th className="py-2 pr-3">Risk</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2 text-right pr-2">AI Explain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F3DFCE]">
                    {detailData.events.map((ev) => (
                      <tr key={ev.id} className="hover:bg-[#FFF5EC]">
                        <td className="py-2 pr-3 pl-2 whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.created_at)}</td>
                        <td className="py-2 pr-3 font-bold text-[#2D1E18]">
                          {ev.attack_type}
                          {ev.matched_rule ? ` (${ev.matched_rule})` : ''}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[#5C4339]">{ev.source_ip}</td>
                        <td className="py-2 pr-3 text-[#5C4339]">{ev.website_domain}</td>
                        <td className="py-2 pr-3 font-mono text-[#7C5C4E] max-w-[220px] truncate">
                          {ev.method} {ev.endpoint}
                        </td>
                        <td className="py-2 pr-3 uppercase font-medium text-[#2D1E18]">
                          {ev.risk_level} ({ev.risk_score})
                        </td>
                        <td className="py-2 pr-3">
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                              ev.action_taken === 'blocked' || ev.action_taken === 'rate_limited'
                                ? 'bg-[#FFB5AB]/40 text-[#7A1E17]'
                                : ev.action_taken === 'monitored'
                                ? 'bg-[#FFD3AC]/60 text-[#6E4523]'
                                : 'bg-[#FFF6E5] text-[#5C3D0E]'
                            }`}
                          >
                            {ev.action_taken}
                          </span>
                        </td>
                        <td className="py-2 pr-2 text-right">
                          <button
                            type="button"
                            onClick={() => explainAlert(ev.id)}
                            className="rounded-lg border border-[#E39A7B] px-2.5 py-0.5 text-[11px] font-semibold text-[#7A3519] hover:bg-[#FFD3AC]/40"
                          >
                            Explain
                          </button>
                        </td>
                      </tr>
                    ))}
                    {!detailData.events.length && (
                      <tr>
                        <td colSpan={8} className="py-4 text-center text-[#967568]">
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
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 lg:col-span-2 shadow-sm">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#2D1E18]">Security Activity (Last 7 Days)</h3>
            <span className="text-xs text-[#7C5C4E]">Deployment: {summary?.deployment_mode || 'self-hosted'}</span>
          </div>
          <TrafficChart data={summary?.activity_series || []} height={200} />
        </div>

        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
          <h3 className="text-sm font-bold text-[#2D1E18]">AI Security Assistant (Offline)</h3>
          <p className="text-xs text-[#6E5045]">
            Ask any security question in plain English — no external internet needed.
          </p>
          <form onSubmit={askAi} className="flex gap-2 text-xs">
            <input
              value={aiQuestion}
              onChange={(e) => setAiQuestion(e.target.value)}
              placeholder="e.g. Am I safe from SQL injection?"
              className="flex-1 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <button type="submit" className="rounded-xl bg-[#E39A7B] px-3.5 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
              Ask
            </button>
          </form>
          {aiAnswer && (
            <div className="whitespace-pre-line rounded-xl border border-[#FFD3AC] bg-[#FFF7EE] p-3 text-sm leading-6 text-[#2D1E18]">
              {aiAnswer}
            </div>
          )}
          <div className="pt-2 border-t border-[#F3DFCE] space-y-1.5 text-xs">
            <p className="font-semibold text-[#5C4339]">Top Attack Types</p>
            {(summary?.attack_breakdown || []).slice(0, 4).map((item) => (
              <div key={item.type} className="flex justify-between text-[#7C5C4E]">
                <span>{item.type}</span>
                <span className="text-[#9E4F30] font-bold">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
          <h3 className="text-sm font-bold text-[#2D1E18]">Recent Security Alerts</h3>
          {explainedAlert && (
            <div className="rounded-xl border border-[#FFD3AC] bg-[#FFF7EE] p-3.5 text-xs space-y-1">
              <div className="flex justify-between">
                <strong className="text-[#2D1E18]">{explainedAlert.headline}</strong>
                <button type="button" onClick={() => setExplainedAlert(null)} className="text-[#7C5C4E] hover:text-[#2D1E18]">
                  ✕
                </button>
              </div>
              <p className="text-[#5C4339]">{explainedAlert.simple_summary}</p>
              <p className="font-medium text-[#5C3D0E]">{explainedAlert.what_firewall_did}</p>
              <p className="text-[#7A3519]">Tip: {explainedAlert.next_step}</p>
            </div>
          )}
          <div className="space-y-2.5">
            {(summary?.recent_alerts || []).map((alert) => (
              <div
                key={alert.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <p className="font-bold text-[#2D1E18]">
                    {alert.attack_type} · <span className="text-[#7C5C4E] font-mono">{alert.source_ip}</span>
                  </p>
                  <p className="mt-0.5 text-[#6E5045]">
                    {alert.website_domain} → {alert.method} {alert.endpoint}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => explainAlert(alert.id)}
                    className="rounded-lg border border-[#E39A7B] px-2.5 py-0.5 text-[11px] font-semibold text-[#7A3519] hover:bg-[#FFD3AC]/40"
                  >
                    Explain
                  </button>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                      alert.action_taken === 'blocked' || alert.action_taken === 'rate_limited'
                        ? 'bg-[#FFB5AB]/45 text-[#7A1E17]'
                        : 'bg-[#FFD3AC]/60 text-[#6E4523]'
                    }`}
                  >
                    {alert.action_taken}
                  </span>
                </div>
              </div>
            ))}
            {!summary?.recent_alerts?.length && (
              <p className="text-sm text-[#967568]">No recent alerts.</p>
            )}
          </div>
        </div>

        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold text-[#2D1E18]">Live WAF &amp; ML Inspection Simulator</h3>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(PRESETS).map(([key, preset]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSim(preset)}
                  className="rounded-lg border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 text-[11px] font-medium text-[#5C4339] hover:border-[#E39A7B] cursor-pointer"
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
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <input
                value={sim.source_ip}
                onChange={(e) => setSim({ ...sim, source_ip: e.target.value })}
                placeholder="Source IP"
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <select
                value={sim.method}
                onChange={(e) => setSim({ ...sim, method: e.target.value })}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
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
                className="col-span-2 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
            </div>
            <input
              value={sim.query}
              onChange={(e) => setSim({ ...sim, query: e.target.value })}
              placeholder="Query string"
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
            <input
              value={sim.body}
              onChange={(e) => setSim({ ...sim, body: e.target.value })}
              placeholder="Request body"
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
            <button
              type="submit"
              disabled={running}
              className="w-full rounded-xl bg-[#E39A7B] py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer"
            >
              {running ? 'Inspecting...' : 'Send Through SentinelWAF'}
            </button>
          </form>

          {simResult && (
            <div
              className={`mt-3 rounded-xl border p-3.5 text-xs ${
                simResult.action_taken === 'blocked' || simResult.action_taken === 'rate_limited'
                  ? 'border-[#E06D60] bg-[#FFB5AB]/30'
                  : simResult.action_taken === 'monitored'
                  ? 'border-[#DBB06B] bg-[#FFD3AC]/40'
                  : 'border-[#DBB06B] bg-[#FFF6E5]'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-bold">
                  {simResult.action_taken === 'blocked' || simResult.action_taken === 'rate_limited' ? (
                    <span className="text-[#7A1E17] uppercase">ATTACK {simResult.action_taken}</span>
                  ) : simResult.action_taken === 'monitored' ? (
                    <span className="text-[#6E4523] uppercase">THREAT MONITORED</span>
                  ) : (
                    <span className="text-[#5C3D0E] uppercase">ALLOWED (SAFE)</span>
                  )}
                </span>
                <span className="text-[#5C4339]">
                  Risk: {simResult.threat_intel?.risk_score} ({simResult.threat_intel?.risk_level}) · ML:{' '}
                  {simResult.threat_intel?.ml_anomaly_score}
                </span>
              </div>
              <p className="mt-1 text-[#2D1E18]">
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
