import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { formatIST } from '../utils/time';
import { KpiCard, SeverityPill } from '../components/enterprise/Common';

const REPORT_TYPES = [
  ['summary', 'Daily / Period Security Summary'],
  ['attack_detection', 'Attack Detection Report'],
  ['blocked_traffic', 'Blocked Traffic Report'],
  ['suspicious_activity', 'Suspicious Activity Report'],
  ['protocol_monitoring', 'Protocol Monitoring Report'],
  ['incident_investigation', 'Incident Investigation Report'],
  ['firewall_health', 'Firewall Health Report'],
];

export function ReportsPage() {
  const [period, setPeriod] = useState('daily');
  const [reportType, setReportType] = useState('summary');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [severity, setSeverity] = useState('all');
  const [report, setReport] = useState(null);
  const [downloading, setDownloading] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    const params = new URLSearchParams({
      period,
      report_type: reportType,
      start_date: startDate,
      end_date: endDate,
      severity,
    });
    apiRequest(`/api/reports?${params.toString()}`)
      .then((res) => { setReport(res); setError(''); })
      .catch((e) => setError(e.message));
  }, [period, reportType, startDate, endDate, severity]);

  const downloadFile = async (fmt) => {
    setError('');
    setDownloading(fmt);
    try {
      const token = localStorage.getItem('sentinel_token');
      const base = import.meta.env.VITE_API_URL || '';
      const params = new URLSearchParams({
        period,
        report_type: reportType,
        start_date: startDate,
        end_date: endDate,
        severity,
      });
      const res = await fetch(`${base}/api/reports/${fmt}?${params.toString()}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) throw new Error(`Failed to generate ${fmt.toUpperCase()} (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sentinelwaf-${period}-${reportType}-report.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    } finally {
      setDownloading('');
    }
  };

  const s = report?.summary || {};
  const topAttack = report?.attack_statistics?.[0];

  return (
    <div className="space-y-5 text-xs">
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-3 print:border-none">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-[#2D1E18]">Enterprise Security Reporting</h2>
            <p className="text-[#6E5045]">{report?.data_origin || 'Live security reports with CSV, PDF, and Print-ready export.'}</p>
          </div>
          <div className="flex flex-wrap gap-2 print:hidden">
            <button type="button" onClick={() => downloadFile('csv')} disabled={Boolean(downloading)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/60">
              {downloading === 'csv' ? 'Preparing CSV...' : 'Export CSV'}
            </button>
            <button type="button" onClick={() => downloadFile('pdf')} disabled={Boolean(downloading)} className="rounded-xl bg-[#E39A7B] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#d78665]">
              {downloading === 'pdf' ? 'Preparing PDF...' : 'Export PDF'}
            </button>
            <button type="button" onClick={() => window.print()} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/60">
              Print Report
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5 print:hidden">
          <select value={period} onChange={(e) => setPeriod(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="daily">Daily Security Summary</option>
            <option value="weekly">Weekly Threat Report</option>
            <option value="monthly">Monthly Security Report</option>
          </select>
          <select value={reportType} onChange={(e) => setReportType(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            {REPORT_TYPES.map(([val, label]) => <option key={val} value={val}>{label}</option>)}
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Severities</option>
            {['critical', 'high', 'medium', 'low'].map((lv) => <option key={lv} value={lv}>{lv.toUpperCase()}</option>)}
          </select>
          <input type="date" value={startDate} onChange={(e) => setStartDate(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" title="Custom start date" />
          <input type="date" value={endDate} onChange={(e) => setEndDate(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" title="Custom end date" />
        </div>
      </div>

      {error && <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-4 py-2 text-[#7A1E17]">{error}</div>}

      {report && (
        <>
          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
            <div className="flex justify-between">
              <h3 className="text-sm font-semibold text-[#2D1E18]">Executive Summary</h3>
              <span className="text-[#8B6A5C]">Generated: {formatIST(report.generated_at)}</span>
            </div>
            <p className="text-[#5C4339] leading-relaxed">
              Over the selected period ({report.window_days} day window), SentinelWAF inspected{' '}
              <strong className="text-[#2D1E18]">{s.total_requests ?? 0}</strong> event(s) in <strong className="text-[#2D1E18]">{(report.firewall_mode || 'blocking').toUpperCase()}</strong> mode.
              It allowed <strong className="text-[#5C3D0E]">{s.allowed_requests ?? 0}</strong> normal requests, blocked{' '}
              <strong className="text-[#7A1E17]">{s.blocked_requests ?? 0}</strong> events ({s.block_rate_percent ?? 0}% block rate), confirmed{' '}
              <strong className="text-[#2D1E18]">{s.confirmed_attacks ?? 0}</strong> attack(s), and flagged <strong className="text-[#7A3519]">{s.suspicious_events ?? 0}</strong> suspicious event(s).
              {topAttack ? ` Most frequent category: ${topAttack.attack_type} (${topAttack.count}).` : ''}
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <KpiCard label="Total Security Events" value={s.total_requests ?? 0} accent="sky" />
            <KpiCard label="Confirmed Attacks" value={s.confirmed_attacks ?? 0} accent="rose" />
            <KpiCard label="Suspicious Events" value={s.suspicious_events ?? 0} accent="amber" />
            <KpiCard label="Blocked Connections" value={s.blocked_requests ?? 0} accent="emerald" />
            <KpiCard label="Allowed Traffic" value={s.allowed_requests ?? 0} accent="slate" />
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
              <h4 className="font-semibold text-[#2D1E18]">Top Attack Categories</h4>
              {(report.attack_statistics || []).map((a) => (
                <div key={a.attack_type} className="flex justify-between border-b border-[#F1DEC9] py-1.5 text-[#5C4339]">
                  <span>{a.attack_type}</span><strong className="text-[#2D1E18]">{a.count}</strong>
                </div>
              ))}
              {!(report.attack_statistics || []).length && <p className="text-[#967568]">No attacks recorded.</p>}
            </div>

            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
              <h4 className="font-semibold text-[#2D1E18]">Top Source IPs</h4>
              {(report.top_attacker_ips || []).map((ip) => (
                <div key={ip.source_ip} className="flex justify-between border-b border-[#F1DEC9] py-1.5 font-mono text-[#5C4339]">
                  <span>{ip.source_ip}</span><strong className="text-[#2D1E18]">{ip.count}</strong>
                </div>
              ))}
              {!(report.top_attacker_ips || []).length && <p className="text-[#967568]">No source IP alerts recorded.</p>}
            </div>

            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
              <h4 className="font-semibold text-[#2D1E18]">Protocol Breakdown</h4>
              {(report.protocol_statistics || []).map((p) => (
                <div key={p.protocol} className="flex justify-between border-b border-[#F1DEC9] py-1.5 text-[#5C4339]">
                  <span>{p.protocol}</span><strong className="text-[#2D1E18]">{p.count}</strong>
                </div>
              ))}
            </div>
          </div>

          {report.health_snapshot && (
            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-1">
              <h4 className="font-semibold text-[#2D1E18]">Firewall Health Snapshot: {report.health_snapshot.health_status}</h4>
              <p className="text-[#5C4339]">{report.health_snapshot.status_note}</p>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
              <h4 className="font-semibold text-[#2D1E18]">Important Correlated Incidents ({(report.important_incidents || []).length})</h4>
              {(report.important_incidents || []).slice(0, 8).map((inc) => (
                <div key={inc.id} className="flex items-center justify-between border-b border-[#F1DEC9] py-1.5">
                  <span className="text-[#2D1E18]">{inc.incident_code}: {inc.title}</span>
                  <SeverityPill severity={inc.severity} />
                </div>
              ))}
              {!(report.important_incidents || []).length && <p className="text-[#967568]">No correlated incidents in scope.</p>}
            </div>

            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
              <h4 className="font-semibold text-[#2D1E18]">Monitoring Limitations & Recommendations</h4>
              {(report.monitoring_limitations || []).map((l, i) => (
                <p key={i} className="text-[#7A3519]">• {l}</p>
              ))}
              {(report.recommendations || []).map((r, i) => (
                <p key={i} className="text-[#5C4339]">✓ {r}</p>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
