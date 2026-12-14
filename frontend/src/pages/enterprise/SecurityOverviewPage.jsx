import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { formatIST } from '../../utils/time';
import {
  KpiCard,
  SEVERITY_COLORS,
  SeverityPill,
  SimpleBarChart,
  SimpleDonutChart,
  SimpleLineChart,
  TimeRangeControls,
} from '../../components/enterprise/Common';

export function SecurityOverviewPage({ onNavigate, onDrillEvents }) {
  const [timeRange, setTimeRange] = useState('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [scanMsg, setScanMsg] = useState('');

  const load = async () => {
    const params = new URLSearchParams({
      time_range: timeRange,
      start_date: startDate,
      end_date: endDate,
      page_size: '50',
    });
    const res = await apiRequest(`/api/attack-monitoring/overview?${params.toString()}`);
    setData(res);
    setLoading(false);
  };

  useEffect(() => {
    load().catch(() => setLoading(false));
    const t = setInterval(() => load().catch(() => {}), 8000);
    return () => clearInterval(t);
  }, [timeRange, startDate, endDate]);

  const runSystemScan = async () => {
    setScanning(true);
    try {
      const r = await apiRequest('/api/system/scan', { method: 'POST', body: {} });
      setScanMsg(
        r.telemetry_available === false
          ? 'Host OS socket tables are restricted in this runtime; WAF & proxy telemetry active.'
          : `Scanned ${r.connection_count ?? 0} sockets across ${r.process_count ?? 0} processes · ${(r.findings || []).length} finding(s) · ${r.logged_events ?? 0} logged.`
      );
      await load();
    } finally {
      setScanning(false);
    }
  };

  const kpis = data?.overview?.kpis || {};
  const health = data?.overview?.security_health || 'Healthy';
  const healthBadge =
    health === 'Critical'
      ? 'border-rose-600/60 bg-rose-950/60 text-rose-300'
      : health === 'Warning' || health === 'Monitoring Unavailable'
      ? 'border-amber-600/60 bg-amber-950/60 text-amber-300'
      : 'border-emerald-600/60 bg-emerald-950/60 text-emerald-300';

  const charts = data?.charts || {};
  const coverage = data?.overview?.monitoring_coverage || {};
  const panel = data?.plain_english_panel || {};

  return (
    <div className="space-y-5">
      {/* Top Enterprise Header & Time Range */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-bold text-white">Enterprise Security Overview</h2>
            <span className={`rounded border px-2.5 py-0.5 text-[11px] font-semibold ${healthBadge}`}>
              Health: {health}
            </span>
            <span className="rounded border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-[11px] text-slate-300">
              Posture: {data?.overview?.security_posture || 'Normal'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Active Sources: {(data?.overview?.data_sources_active || []).join(', ') || 'WAF Engine'} · Click any KPI card to drill into filtered Unified Events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <TimeRangeControls
            timeRange={timeRange}
            startDate={startDate}
            endDate={endDate}
            onChangeRange={setTimeRange}
            onChangeStart={setStartDate}
            onChangeEnd={setEndDate}
          />
          <button
            type="button"
            onClick={runSystemScan}
            disabled={scanning}
            className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
          >
            {scanning ? 'Scanning...' : 'Scan Host & Correlate'}
          </button>
        </div>
      </div>

      {scanMsg && (
        <div className="flex items-center justify-between rounded-lg border border-slate-700 bg-[#0d1526] px-4 py-2 text-xs text-slate-200">
          <span>{scanMsg}</span>
          <button type="button" onClick={() => setScanMsg('')} className="text-slate-400 hover:text-white">Dismiss</button>
        </div>
      )}

      {/* Plain-English Security Posture Summary */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 text-xs space-y-1">
        <p className="font-semibold uppercase tracking-wide text-sky-400">What Is My Firewall Telling Me?</p>
        <p className="text-sm font-semibold text-white">{panel.headline || 'Monitoring active across SentinelWAF.'}</p>
        <p className="text-slate-400">
          {panel.summary} Security events include routine traffic and policy checks; <strong>Confirmed Attacks</strong> count only verified rule/exploit matches.
        </p>
      </div>

      {loading && !data ? (
        <p className="py-12 text-center text-xs text-slate-400">Loading Enterprise Security Overview...</p>
      ) : (
        <>
          {/* Phase 1: 10 Clickable KPI Cards */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <KpiCard label="1. Total Security Events" value={kpis.total_security_events ?? 0} subtitle="All recorded traffic & alerts" accent="sky" onClick={() => onDrillEvents({ timeRange })} />
            <KpiCard label="2. Confirmed Attacks" value={kpis.confirmed_attacks ?? 0} subtitle="Verified exploit/rule matches" accent="rose" onClick={() => onDrillEvents({ detectionStatus: 'Confirmed Attack', timeRange })} />
            <KpiCard label="3. Suspicious Activities" value={kpis.suspicious_activities ?? 0} subtitle="Needs investigation / unconfirmed" accent="amber" onClick={() => onDrillEvents({ detectionStatus: 'suspicious_all', timeRange })} />
            <KpiCard label="4. Critical Threats" value={kpis.critical_threats ?? 0} subtitle="Urgent security attention" accent="rose" onClick={() => onDrillEvents({ severity: 'CRITICAL', timeRange })} />
            <KpiCard label="5. High-Severity Threats" value={kpis.high_severity_threats ?? 0} subtitle="Significant threats" accent="orange" onClick={() => onDrillEvents({ severity: 'HIGH', timeRange })} />
            <KpiCard label="6. Blocked Connections" value={kpis.blocked_connections ?? 0} subtitle="Actively stopped by proxy/WAF" accent="emerald" onClick={() => onDrillEvents({ action: 'blocked_all', timeRange })} />
            <KpiCard label="7. Allowed Connections" value={kpis.allowed_connections ?? 0} subtitle="Permitted legitimate traffic" accent="slate" onClick={() => onDrillEvents({ action: 'Allowed', timeRange })} />
            <KpiCard label="8. Active Incidents" value={kpis.active_incidents ?? 0} subtitle="Correlated open cases" accent="amber" onClick={() => onNavigate('incidents')} />
            <KpiCard label="9. Monitored Hosts" value={kpis.monitored_hosts ?? 0} subtitle="Observed IPs & host targets" accent="sky" onClick={() => onNavigate('network-discovery')} />
            <KpiCard label="10. Firewall Health" value={health} subtitle={data?.overview?.health_detail || 'System telemetry'} accent={health === 'Healthy' ? 'emerald' : 'amber'} onClick={() => onNavigate('system-health')} />
          </div>

          {/* Phase 1 Charts & Overview Row */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <SimpleDonutChart
              title="Threat Distribution"
              subtitle="Events split by Critical, High, Medium, and Low severity"
              slices={(charts.attacks_by_severity || []).map((s) => ({ ...s, color: SEVERITY_COLORS[s.label]?.hex }))}
              onSliceClick={(lvl) => onDrillEvents({ severity: lvl, timeRange })}
            />
            <SimpleLineChart
              title="Attack Activity Timeline"
              subtitle="Hourly attack detection frequency"
              data={charts.attacks_over_time || []}
            />
            <SimpleBarChart
              title="Protocol Distribution"
              subtitle="Observed traffic across network & application protocols"
              items={(charts.events_by_protocol || []).slice(0, 6)}
              barClass="bg-sky-500"
              onBarClick={(p) => onDrillEvents({ protocol: p, timeRange })}
            />
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <SimpleBarChart
              title="Most Targeted Hosts"
              subtitle="Targets receiving the most traffic or attack probes"
              items={(charts.top_targeted_ips || []).slice(0, 6)}
              barClass="bg-amber-500"
              onBarClick={(tgt) => onDrillEvents({ destinationIp: tgt, timeRange })}
            />
            <SimpleBarChart
              title="Top Source IP Addresses"
              subtitle="Clients generating the highest event counts"
              items={(charts.top_source_ips || []).slice(0, 6)}
              barClass="bg-rose-500"
              onBarClick={(ip) => onDrillEvents({ sourceIp: ip, timeRange })}
            />
            <SimpleDonutChart
              title="Firewall Response Statistics"
              subtitle="Blocked/Dropped vs Allowed vs Alerted"
              slices={[
                { label: 'Blocked / Dropped', count: charts.blocked_vs_allowed?.[0]?.count || 0, color: '#22c55e' },
                { label: 'Allowed', count: charts.blocked_vs_allowed?.[1]?.count || 0, color: '#64748b' },
                { label: 'Alerted / Logged', count: charts.blocked_vs_allowed?.[2]?.count || 0, color: '#eab308' },
              ]}
            />
          </div>

          {/* Recent Incidents + Monitoring Coverage */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 text-xs">
            <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Recent Correlated Security Incidents</h3>
                <button type="button" onClick={() => onNavigate('incidents')} className="text-sky-400 hover:underline">
                  Manage All Incidents →
                </button>
              </div>
              {(data?.overview?.recent_incidents || []).length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="border-b border-slate-800 text-slate-400 uppercase text-[11px]">
                      <tr>
                        <th className="py-2 pr-3">Code</th>
                        <th className="py-2 pr-3">Title</th>
                        <th className="py-2 pr-3">Severity</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 text-right">Events</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {(data?.overview?.recent_incidents || []).map((inc) => (
                        <tr key={inc.id} onClick={() => onNavigate('incidents')} className="cursor-pointer hover:bg-slate-800/40">
                          <td className="py-2 pr-3 font-mono text-sky-300">{inc.incident_code}</td>
                          <td className="py-2 pr-3 text-slate-200">{inc.title}</td>
                          <td className="py-2 pr-3"><SeverityPill severity={inc.severity} /></td>
                          <td className="py-2 pr-3 text-slate-300">{inc.status}</td>
                          <td className="py-2 text-right font-semibold text-white">{inc.event_count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="py-6 text-center text-slate-500">No correlated multi-event incidents recorded in this period.</p>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Monitoring Coverage</h3>
                <button type="button" onClick={() => onNavigate('detection-matrix')} className="text-sky-400 hover:underline">
                  Matrix →
                </button>
              </div>
              <div className="space-y-2">
                <div className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-3 py-2">
                  <span className="text-emerald-300">Fully Implemented</span>
                  <span className="font-bold text-white">{coverage.implemented ?? 0}</span>
                </div>
                <div className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-3 py-2">
                  <span className="text-amber-300">Partially Implemented</span>
                  <span className="font-bold text-white">{coverage.partial ?? 0}</span>
                </div>
                <div className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-3 py-2">
                  <span className="text-slate-400">Not Implemented (No DPI/Auth)</span>
                  <span className="font-bold text-white">{coverage.not_implemented ?? 0}</span>
                </div>
                <div className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-3 py-2">
                  <span className="text-rose-300">Monitoring Unavailable</span>
                  <span className="font-bold text-white">{coverage.unavailable ?? 0}</span>
                </div>
              </div>
              <p className="text-[11px] text-slate-400">
                Unsupported raw-packet attacks (SYN/UDP/ICMP flood, DNS tunneling) are transparently reported as Not Implemented.
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
