import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { formatIST } from '../utils/time';

export function AttacksPage() {
  const [events, setEvents] = useState([]);
  const [attackType, setAttackType] = useState('all');
  const [riskLevel, setRiskLevel] = useState('all');
  const [actionTaken, setActionTaken] = useState('all');
  const [ipFilter, setIpFilter] = useState('');
  const [explanation, setExplanation] = useState(null);

  const load = async (overrides = {}) => {
    const typeVal = overrides.attackType ?? attackType;
    const riskVal = overrides.riskLevel ?? riskLevel;
    const actionVal = overrides.actionTaken ?? actionTaken;

    const params = new URLSearchParams();
    if (typeVal !== 'all') params.set('attack_type', typeVal);
    if (riskVal !== 'all') params.set('risk_level', riskVal);
    if (actionVal !== 'all') params.set('action_taken', actionVal);
    if (ipFilter.trim()) params.set('source_ip', ipFilter.trim());
    const res = await apiRequest(`/api/events?${params.toString()}`);
    setEvents(res.events || []);
  };

  useEffect(() => {
    load().catch(() => {});
    const timer = setInterval(() => {
      load().catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [attackType, riskLevel, actionTaken, ipFilter]);

  const explainAlert = async (eventId) => {
    const res = await apiRequest(`/api/ai/explain/${eventId}`);
    setExplanation(res.explanation);
  };

  const applyQuickView = (view) => {
    if (view === 'all') {
      setAttackType('all');
      setActionTaken('all');
    } else if (view === 'legitimate') {
      setAttackType('None');
      setActionTaken('allowed');
    } else if (view === 'blocked') {
      setAttackType('all');
      setActionTaken('blocked');
    }
  };

  const badgeRisk = (risk) => {
    const map = {
      critical: 'bg-rose-500/20 text-rose-300',
      high: 'bg-orange-500/20 text-orange-300',
      medium: 'bg-amber-500/20 text-amber-300',
      low: 'bg-slate-700 text-slate-300',
    };
    return map[risk] || map.low;
  };

  const legitimateCount = events.filter((e) => e.action_taken === 'allowed').length;
  const threatCount = events.filter((e) => e.action_taken !== 'allowed').length;

  return (
    <div className="space-y-4">
      {explanation && (
        <div className="rounded-xl border border-indigo-500/40 bg-indigo-950/30 p-5 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">
              AI Security Assistant — {explanation.headline}
            </h3>
            <button
              onClick={() => setExplanation(null)}
              className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 hover:bg-slate-800"
            >
              Close
            </button>
          </div>
          <p className="text-slate-200">
            <strong>In Simple Words:</strong> {explanation.simple_summary}
          </p>
          <p className="text-slate-300">
            <strong>What Happened:</strong> {explanation.what_happened}
          </p>
          <p className="text-slate-300">
            <strong>Why It Matters:</strong> {explanation.why_it_matters}
          </p>
          <p className="text-emerald-300">
            <strong>What SentinelWAF Did:</strong> {explanation.what_firewall_did}
          </p>
          <p className="text-indigo-200">
            <strong>Next Step:</strong> {explanation.next_step}
          </p>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900 p-1 text-xs font-medium">
          <button
            onClick={() => applyQuickView('all')}
            className={`rounded-lg px-3.5 py-1.5 transition ${
              attackType === 'all' && actionTaken === 'all'
                ? 'bg-indigo-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            All Traffic ({events.length})
          </button>
          <button
            onClick={() => applyQuickView('blocked')}
            className={`rounded-lg px-3.5 py-1.5 transition ${
              actionTaken === 'blocked'
                ? 'bg-rose-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Blocked Attacks ({threatCount})
          </button>
          <button
            onClick={() => applyQuickView('legitimate')}
            className={`rounded-lg px-3.5 py-1.5 transition ${
              actionTaken === 'allowed'
                ? 'bg-emerald-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Legitimate Traffic ({legitimateCount})
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
        <select
          value={attackType}
          onChange={(e) => setAttackType(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
        >
          <option value="all">All Traffic & Attack Types</option>
          <option value="None">Legitimate Traffic (Safe)</option>
          <option value="SQL Injection">SQL Injection</option>
          <option value="XSS">XSS</option>
          <option value="RCE">RCE</option>
          <option value="Path Traversal">Path Traversal</option>
          <option value="Rate Limit">Rate Limit</option>
          <option value="Anomalous Traffic">Anomalous Traffic</option>
          <option value="Coraza OWASP CRS">Coraza OWASP CRS</option>
        </select>

        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
        >
          <option value="all">All Risk Levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={actionTaken}
          onChange={(e) => setActionTaken(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
        >
          <option value="all">All Actions</option>
          <option value="allowed">Allowed (Legitimate)</option>
          <option value="blocked">Blocked</option>
          <option value="rate_limited">Rate Limited</option>
          <option value="monitored">Monitored</option>
        </select>

        <input
          value={ipFilter}
          onChange={(e) => setIpFilter(e.target.value)}
          placeholder="Filter by Source IP..."
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
        />
        <button
          onClick={() => load()}
          className="rounded-lg bg-indigo-600 px-3.5 py-2 font-semibold text-white hover:bg-indigo-500"
        >
          Refresh
        </button>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Time (IST)</th>
              <th className="px-4 py-3">Traffic / Attack Type</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Website</th>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Risk</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3 text-right">AI Assistant</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {events.map((ev) => {
              const isLegit = ev.attack_type === 'None' && ev.action_taken === 'allowed';
              return (
                <tr key={ev.id} className="hover:bg-slate-800/30">
                  <td className="whitespace-nowrap px-4 py-3 text-slate-400">{formatIST(ev.created_at)}</td>
                  <td className="px-4 py-3 font-medium">
                    {isLegit ? (
                      <span className="text-emerald-300">Legitimate Traffic</span>
                    ) : (
                      <span className="text-white">
                        {ev.attack_type}
                        {ev.matched_rule && (
                          <span className="ml-1.5 text-[10px] text-slate-400">({ev.matched_rule})</span>
                        )}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{ev.source_ip}</td>
                  <td className="px-4 py-3 text-slate-300">{ev.website_domain}</td>
                  <td className="max-w-xs truncate px-4 py-3 font-mono text-slate-400">
                    {ev.method} {ev.endpoint}
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase ${badgeRisk(ev.risk_level)}`}>
                      {ev.risk_level} ({ev.risk_score})
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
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
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => explainAlert(ev.id)}
                      className="rounded-md border border-indigo-500/40 bg-indigo-500/10 px-2.5 py-1 text-[11px] font-medium text-indigo-300 hover:bg-indigo-500/20"
                    >
                      Explain Simply
                    </button>
                  </td>
                </tr>
              );
            })}
            {!events.length && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                  No traffic events match your filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
