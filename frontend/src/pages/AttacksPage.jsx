import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function AttacksPage() {
  const [events, setEvents] = useState([]);
  const [attackType, setAttackType] = useState('all');
  const [riskLevel, setRiskLevel] = useState('all');
  const [actionTaken, setActionTaken] = useState('all');
  const [ipFilter, setIpFilter] = useState('');

  const load = async () => {
    const params = new URLSearchParams();
    if (attackType !== 'all') params.set('attack_type', attackType);
    if (riskLevel !== 'all') params.set('risk_level', riskLevel);
    if (actionTaken !== 'all') params.set('action_taken', actionTaken);
    if (ipFilter.trim()) params.set('source_ip', ipFilter.trim());
    const res = await apiRequest(`/api/events?${params.toString()}`);
    setEvents(res.events || []);
  };

  useEffect(() => {
    load().catch(() => {});
  }, [attackType, riskLevel, actionTaken]);

  const badgeRisk = (risk) => {
    const map = {
      critical: 'bg-rose-500/20 text-rose-300',
      high: 'bg-orange-500/20 text-orange-300',
      medium: 'bg-amber-500/20 text-amber-300',
      low: 'bg-slate-700 text-slate-300',
    };
    return map[risk] || map.low;
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
        <select
          value={attackType}
          onChange={(e) => setAttackType(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
        >
          <option value="all">All Attack Types</option>
          <option value="SQL Injection">SQL Injection</option>
          <option value="XSS">XSS</option>
          <option value="RCE">RCE</option>
          <option value="Path Traversal">Path Traversal</option>
          <option value="Rate Limit">Rate Limit</option>
          <option value="Anomalous Traffic">Anomalous Traffic</option>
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
          <option value="blocked">Blocked</option>
          <option value="rate_limited">Rate Limited</option>
          <option value="monitored">Monitored</option>
          <option value="allowed">Allowed</option>
        </select>

        <input
          value={ipFilter}
          onChange={(e) => setIpFilter(e.target.value)}
          placeholder="Filter by Source IP..."
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
        />
        <button
          onClick={load}
          className="rounded-lg bg-indigo-600 px-3.5 py-2 font-semibold text-white hover:bg-indigo-500"
        >
          Refresh
        </button>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Time</th>
              <th className="px-4 py-3">Attack Type</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Website</th>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Risk</th>
              <th className="px-4 py-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {events.map((ev) => (
              <tr key={ev.id} className="hover:bg-slate-800/30">
                <td className="whitespace-nowrap px-4 py-3 text-slate-400">{ev.created_at}</td>
                <td className="px-4 py-3 font-medium text-white">
                  {ev.attack_type}
                  {ev.matched_rule && <span className="ml-1.5 text-[10px] text-slate-400">({ev.matched_rule})</span>}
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
              </tr>
            ))}
            {!events.length && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No security events match your filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
