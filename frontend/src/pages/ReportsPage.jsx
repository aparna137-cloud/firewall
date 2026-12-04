import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { StatCard } from '../components/StatCard';
import { TrafficChart } from '../components/TrafficChart';

export function ReportsPage() {
  const [period, setPeriod] = useState('daily');
  const [report, setReport] = useState(null);

  useEffect(() => {
    apiRequest(`/api/reports?period=${period}`).then(setReport).catch(() => {});
  }, [period]);

  const exportJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelwaf-${period}-report.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const s = report?.summary || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900 p-1 text-xs font-medium">
          {[
            ['daily', 'Daily Report'],
            ['weekly', 'Weekly Report'],
            ['monthly', 'Monthly Report'],
          ].map(([id, label]) => (
            <button
              key={id}
              onClick={() => setPeriod(id)}
              className={`rounded-lg px-4 py-2 transition ${
                period === id ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          onClick={exportJson}
          className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
        >
          Export JSON Report
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard title="Total Requests" value={s.total_requests ?? 0} subtitle={`Last ${report?.window_days ?? 1} day(s)`} accent="indigo" />
        <StatCard title="Blocked Traffic" value={s.blocked_requests ?? 0} subtitle={`${s.block_rate_percent ?? 0}% block rate`} accent="rose" />
        <StatCard title="Allowed Traffic" value={s.allowed_requests ?? 0} subtitle="Clean requests" accent="emerald" />
        <StatCard title="False Positives Mitigated" value={s.false_positives_mitigated ?? 0} subtitle="Reduced by ML engine" accent="amber" />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <h3 className="mb-4 text-sm font-semibold text-white">Blocked vs Allowed Timeline</h3>
          <TrafficChart data={report?.timeline || []} height={200} />
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="mb-3 text-sm font-semibold text-white">Attack Statistics</h3>
            <div className="space-y-2 text-xs">
              {(report?.attack_statistics || []).map((row) => (
                <div key={row.attack_type} className="flex justify-between">
                  <span className="text-slate-300">{row.attack_type}</span>
                  <span className="font-semibold text-rose-300">{row.count}</span>
                </div>
              ))}
              {!report?.attack_statistics?.length && (
                <p className="text-slate-500">No attacks in this window.</p>
              )}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="mb-3 text-sm font-semibold text-white">Top Source IPs</h3>
            <div className="space-y-2 text-xs">
              {(report?.top_attacker_ips || []).map((row) => (
                <div key={row.source_ip} className="flex justify-between font-mono">
                  <span className="text-slate-300">{row.source_ip}</span>
                  <span className="font-semibold text-amber-300">{row.count}</span>
                </div>
              ))}
              {!report?.top_attacker_ips?.length && (
                <p className="text-slate-500">No attacker IPs logged.</p>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
