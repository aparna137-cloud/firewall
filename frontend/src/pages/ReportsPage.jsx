import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { StatCard } from '../components/StatCard';
import { TrafficChart } from '../components/TrafficChart';
import { formatIST } from '../utils/time';

export function ReportsPage() {
  const [period, setPeriod] = useState('daily');
  const [report, setReport] = useState(null);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    apiRequest(`/api/reports?period=${period}`).then(setReport).catch(() => {});
  }, [period]);

  const downloadPdf = async () => {
    setError('');
    setDownloading(true);
    try {
      const token = localStorage.getItem('sentinel_token');
      const base = import.meta.env.VITE_API_URL || '';
      const res = await fetch(`${base}/api/reports/pdf?period=${period}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) {
        throw new Error(`Failed to generate PDF (${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sentinelwaf-${period}-security-report.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    } finally {
      setDownloading(false);
    }
  };

  const s = report?.summary || {};
  const topAttack = report?.attack_statistics?.[0];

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

        <div className="flex items-center gap-3">
          {report?.generated_at && (
            <span className="text-xs text-slate-400">
              Updated: {formatIST(report.generated_at)}
            </span>
          )}
          <button
            onClick={downloadPdf}
            disabled={downloading}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-60"
          >
            {downloading ? 'Preparing PDF...' : 'Download PDF Report'}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      {report && (
        <div className="rounded-xl border border-indigo-500/30 bg-indigo-950/25 p-4 text-xs text-slate-200">
          <strong className="text-white">Simple Summary:</strong> Over the last{' '}
          {report.window_days} day(s), SentinelWAF inspected{' '}
          <strong>{s.total_requests ?? 0}</strong> request(s), allowed{' '}
          <strong className="text-emerald-300">{s.allowed_requests ?? 0}</strong> safe visitor(s), and
          blocked <strong className="text-rose-300">{s.blocked_requests ?? 0}</strong> suspicious
          request(s) ({s.block_rate_percent ?? 0}% block rate).
          {topAttack
            ? ` Most common threat: ${topAttack.attack_type} (${topAttack.count} hit(s)).`
            : ' No cyberattacks were detected in this window.'}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard title="Total Requests" value={s.total_requests ?? 0} subtitle={`Last ${report?.window_days ?? 1} day(s)`} accent="indigo" />
        <StatCard title="Blocked Traffic" value={s.blocked_requests ?? 0} subtitle={`${s.block_rate_percent ?? 0}% block rate`} accent="rose" />
        <StatCard title="Allowed Traffic" value={s.allowed_requests ?? 0} subtitle="Clean requests" accent="emerald" />
        <StatCard title="False Positives Mitigated" value={s.false_positives_mitigated ?? 0} subtitle="Reduced by ML engine" accent="amber" />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <h3 className="mb-4 text-sm font-semibold text-white">Blocked vs Allowed Timeline (IST)</h3>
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
