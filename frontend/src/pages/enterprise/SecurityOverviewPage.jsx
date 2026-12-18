import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { subscribeOrgRealtime } from '../../api/firebaseClient';
import { useAuth } from '../../context/AuthContext';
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
  const { user } = useAuth();
  const [timeRange, setTimeRange] = useState('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [data, setData] = useState(null);
  const [realtimeMetrics, setRealtimeMetrics] = useState(null);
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

  useEffect(() => {
    let unsubscribe = () => {};
    if (!user?.org_id) return undefined;
    subscribeOrgRealtime(user.org_id, {
      onMetrics: (metrics) => setRealtimeMetrics(metrics),
    })
      .then((fn) => {
        unsubscribe = fn;
      })
      .catch(() => {});
    return () => unsubscribe();
  }, [user?.org_id]);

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
      ? 'border-[#E06D60] bg-[#FFB5AB]/40 text-[#7A1E17]'
      : health === 'Warning' || health === 'Monitoring Unavailable'
      ? 'border-[#DBB06B] bg-[#DBB06B]/30 text-[#6D4C12]'
      : 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]';

  const charts = data?.charts || {};
  const coverage = data?.overview?.monitoring_coverage || {};
  const panel = data?.plain_english_panel || {};
  const scorecard = data?.overview?.system_scorecard || null;

  const gradeBadgeCls = (grade) => {
    if (grade === 'A' || grade === 'B') return 'border-[#DBB06B] bg-[#FDF6E7] text-[#5C3D0E]';
    if (grade === 'C') return 'border-[#FFD3AC] bg-[#FFF5EC] text-[#7A3519]';
    return 'border-[#E06D60] bg-[#FFB5AB]/40 text-[#7A1E17]';
  };

  return (
    <div className="space-y-5">
      {/* Top Header & Time Range */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-bold text-[#2D1E18]">Security Overview Dashboard</h2>
            <span className={`rounded-full border px-3 py-0.5 text-[11px] font-semibold ${healthBadge}`}>
              Health: {health}
            </span>
            <span className="rounded-full border border-[#FFD3AC] bg-[#FFD3AC]/40 px-3 py-0.5 text-[11px] font-semibold text-[#6E4523]">
              Posture: {data?.overview?.security_posture || 'Normal'}
            </span>
            {realtimeMetrics && (
              <span className="rounded-full border border-[#DBB06B] bg-[#DBB06B]/25 px-3 py-0.5 text-[11px] font-semibold text-[#5C3D0E]">
                Firebase Realtime Live ({realtimeMetrics.totalEvents ?? 0} events · {realtimeMetrics.onlineDevices ?? 0} devices online)
              </span>
            )}
          </div>
          <p className="text-xs text-[#7C5C4E]">
            Active Sources: {(data?.overview?.data_sources_active || []).join(', ') || 'WAF Engine'} · Click any KPI card to drill into filtered Security Logs.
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
            className="rounded-xl bg-[#E39A7B] px-3.5 py-2 text-xs font-bold text-[#2D1E18] shadow-sm hover:bg-[#d78665] disabled:opacity-60 transition cursor-pointer"
          >
            {scanning ? 'Scanning...' : 'Scan Host & Correlate'}
          </button>
        </div>
      </div>

      {scanMsg && (
        <div className="flex items-center justify-between rounded-2xl border border-[#FFD3AC] bg-[#FFF7EE] px-4 py-2.5 text-xs text-[#5C4339]">
          <span>{scanMsg}</span>
          <button type="button" onClick={() => setScanMsg('')} className="font-semibold text-[#9E4F30] hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Plain-English Security Posture Summary (Kept Simple & Clear) */}
      <div className="rounded-2xl border border-[#FFD3AC] bg-gradient-to-r from-[#FFF9F2] via-[#FFFDF9] to-[#FFF2EA] p-5 text-xs space-y-1.5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <p className="font-bold uppercase tracking-wider text-[#9E4F30]">What Is My Firewall Telling Me?</p>
        <p className="text-sm font-bold text-[#2D1E18]">{panel.headline || 'Monitoring active across SentinelWAF.'}</p>
        <p className="text-[#5C4339] leading-relaxed">
          {panel.summary} Security events include routine traffic and policy checks; <strong>Confirmed Attacks</strong> count only verified rule/exploit matches.
        </p>
      </div>

      {loading && !data ? (
        <p className="py-12 text-center text-xs text-[#8B6A5C]">Loading Security Overview...</p>
      ) : (
        <>
          {/* System Security Scorecard */}
          {scorecard && (
            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                  <div className={`flex h-16 w-16 shrink-0 flex-col items-center justify-center rounded-2xl border-2 ${gradeBadgeCls(scorecard.grade)}`}>
                    <span className="text-2xl font-extrabold leading-none">{scorecard.grade}</span>
                    <span className="mt-0.5 text-[10px] font-bold">{scorecard.score}/100</span>
                  </div>
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-bold text-[#2D1E18]">System Security Scorecard</h3>
                      <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${gradeBadgeCls(scorecard.grade)}`}>
                        {scorecard.rating}
                      </span>
                      {scorecard.windows_proxy?.supported && (
                        <span
                          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                            scorecard.windows_proxy.enabled
                              ? 'border-[#DBB06B] bg-[#FDF6E7] text-[#5C3D0E]'
                              : 'border-[#E06D60] bg-[#FFB5AB]/40 text-[#7A1E17]'
                          }`}
                        >
                          Windows Proxy: {scorecard.windows_proxy.enabled ? 'ON' : 'OFF'}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-[#6E5045]">
                      Live score across WAF rules, Web Filtering &amp; Proxy, Host Socket visibility, Incident posture, and System Resources.
                    </p>
                  </div>
                </div>
                <div className="w-full sm:w-56 space-y-1">
                  <div className="flex justify-between text-[11px] font-semibold text-[#5C4339]">
                    <span>Overall System Score</span>
                    <span>{scorecard.score}%</span>
                  </div>
                  <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#FAF0E6] border border-[#EED5BE]">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${
                        scorecard.score >= 75
                          ? 'bg-gradient-to-r from-[#DBB06B] to-[#E39A7B]'
                          : scorecard.score >= 60
                          ? 'bg-[#FFD3AC]'
                          : 'bg-[#E06D60]'
                      }`}
                      style={{ width: `${Math.min(100, Math.max(0, scorecard.score))}%` }}
                    />
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
                {(scorecard.categories || []).map((cat) => {
                  const pct = cat.max_score ? Math.round((cat.score / cat.max_score) * 100) : 0;
                  const statusTone =
                    cat.status === 'Good'
                      ? 'text-[#5C3D0E] bg-[#FDF6E7] border-[#DBB06B]'
                      : cat.status === 'Fair'
                      ? 'text-[#7A3519] bg-[#FFF5EC] border-[#FFD3AC]'
                      : 'text-[#7A1E17] bg-[#FFF0ED] border-[#FFB5AB]';
                  return (
                    <button
                      key={cat.key}
                      type="button"
                      onClick={() => cat.target_page && onNavigate(cat.target_page)}
                      className="rounded-xl border border-[#F3DFCE] bg-[#FAF0E6]/55 p-3 text-left transition hover:border-[#E39A7B] hover:bg-[#FFF5EC] cursor-pointer space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-bold text-[#2D1E18]">{cat.name}</span>
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusTone}`}>
                          {cat.score}/{cat.max_score}
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#EFE0D0]">
                        <div
                          className="h-full rounded-full bg-[#E39A7B]"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <p className="text-[11px] text-[#6E5045] leading-snug">{cat.detail}</p>
                    </button>
                  );
                })}
              </div>

              {(scorecard.recommendations || []).length > 0 && (
                <div className="rounded-xl border border-[#FFD3AC] bg-[#FFF7EE] px-3.5 py-2.5 text-xs text-[#6E4523] space-y-1">
                  <p className="font-bold text-[#7A3519]">Action Items to Improve Your Score:</p>
                  <ul className="list-disc pl-4 space-y-0.5">
                    {scorecard.recommendations.map((rec, idx) => (
                      <li key={idx}>{rec}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* 10 Clickable KPI Cards */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <KpiCard label="1. Total Security Events" value={kpis.total_security_events ?? 0} subtitle="All recorded traffic & alerts" accent="peach" onClick={() => onDrillEvents({ timeRange })} />
            <KpiCard label="2. Confirmed Attacks" value={kpis.confirmed_attacks ?? 0} subtitle="Verified exploit/rule matches" accent="coral" onClick={() => onDrillEvents({ detectionStatus: 'Confirmed Attack', timeRange })} />
            <KpiCard label="3. Suspicious Activities" value={kpis.suspicious_activities ?? 0} subtitle="Needs investigation / unconfirmed" accent="sand" onClick={() => onDrillEvents({ detectionStatus: 'suspicious_all', timeRange })} />
            <KpiCard label="4. Critical Threats" value={kpis.critical_threats ?? 0} subtitle="Urgent security attention" accent="coral" onClick={() => onDrillEvents({ severity: 'CRITICAL', timeRange })} />
            <KpiCard label="5. High-Severity Threats" value={kpis.high_severity_threats ?? 0} subtitle="Significant threats" accent="terracotta" onClick={() => onDrillEvents({ severity: 'HIGH', timeRange })} />
            <KpiCard label="6. Blocked Connections" value={kpis.blocked_connections ?? 0} subtitle="Actively stopped by proxy/WAF" accent="terracotta" onClick={() => onDrillEvents({ action: 'blocked_all', timeRange })} />
            <KpiCard label="7. Allowed Connections" value={kpis.allowed_connections ?? 0} subtitle="Permitted legitimate traffic" accent="sand" onClick={() => onDrillEvents({ action: 'Allowed', timeRange })} />
            <KpiCard label="8. Active Incidents" value={kpis.active_incidents ?? 0} subtitle="Correlated open cases" accent="peach" onClick={() => onNavigate('incidents')} />
            <KpiCard label="9. Monitored Hosts" value={kpis.monitored_hosts ?? 0} subtitle="Observed IPs & host targets" accent="peach" onClick={() => onNavigate('network-discovery')} />
            <KpiCard label="10. Firewall Health" value={health} subtitle={data?.overview?.health_detail || 'System telemetry'} accent={health === 'Healthy' ? 'sand' : 'coral'} onClick={() => onNavigate('system-health')} />
          </div>

          {/* Graphical Charts Row 1 */}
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
              barColorHex="#E39A7B"
              onBarClick={(p) => onDrillEvents({ protocol: p, timeRange })}
            />
          </div>

          {/* Graphical Charts Row 2 */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <SimpleBarChart
              title="Most Targeted Hosts"
              subtitle="Targets receiving the most traffic or attack probes"
              items={(charts.top_targeted_ips || []).slice(0, 6)}
              barColorHex="#DBB06B"
              onBarClick={(tgt) => onDrillEvents({ destinationIp: tgt, timeRange })}
            />
            <SimpleBarChart
              title="Top Source IP Addresses"
              subtitle="Clients generating the highest event counts"
              items={(charts.top_source_ips || []).slice(0, 6)}
              barColorHex="#FFB5AB"
              onBarClick={(ip) => onDrillEvents({ sourceIp: ip, timeRange })}
            />
            <SimpleDonutChart
              title="Firewall Response Statistics"
              subtitle="Blocked/Dropped vs Allowed vs Alerted"
              slices={[
                { label: 'Blocked / Dropped', count: charts.blocked_vs_allowed?.[0]?.count || 0, color: '#FFB5AB' },
                { label: 'Allowed', count: charts.blocked_vs_allowed?.[1]?.count || 0, color: '#DBB06B' },
                { label: 'Alerted / Logged', count: charts.blocked_vs_allowed?.[2]?.count || 0, color: '#FFD3AC' },
              ]}
            />
          </div>

          {/* Recent Incidents + Monitoring Coverage */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 text-xs">
            <div className="lg:col-span-2 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-[#2D1E18]">Recent Correlated Security Incidents</h3>
                <button type="button" onClick={() => onNavigate('incidents')} className="font-semibold text-[#9E4F30] hover:underline">
                  Manage All Incidents →
                </button>
              </div>
              {(data?.overview?.recent_incidents || []).length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="border-b border-[#EED5BE] text-[#7C5C4E] uppercase text-[11px]">
                      <tr>
                        <th className="py-2 pr-3">Code</th>
                        <th className="py-2 pr-3">Title</th>
                        <th className="py-2 pr-3">Severity</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 text-right">Events</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#F3DFCE]">
                      {(data?.overview?.recent_incidents || []).map((inc) => (
                        <tr key={inc.id} onClick={() => onNavigate('incidents')} className="cursor-pointer hover:bg-[#FAF0E6]/70">
                          <td className="py-2 pr-3 font-mono font-semibold text-[#9E4F30]">{inc.incident_code}</td>
                          <td className="py-2 pr-3 text-[#2D1E18]">{inc.title}</td>
                          <td className="py-2 pr-3"><SeverityPill severity={inc.severity} /></td>
                          <td className="py-2 pr-3 text-[#5C4339]">{inc.status}</td>
                          <td className="py-2 text-right font-bold text-[#2D1E18]">{inc.event_count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="py-6 text-center text-[#967568]">No correlated multi-event incidents recorded in this period.</p>
              )}
            </div>

            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-[#2D1E18]">Monitoring Coverage</h3>
                <button type="button" onClick={() => onNavigate('detection-matrix')} className="font-semibold text-[#9E4F30] hover:underline">
                  Matrix →
                </button>
              </div>
              <div className="space-y-2">
                <div className="flex justify-between rounded-xl border border-[#DBB06B]/60 bg-[#FDF6E7] px-3 py-2">
                  <span className="font-medium text-[#5C3D0E]">Fully Implemented</span>
                  <span className="font-bold text-[#2D1E18]">{coverage.implemented ?? 0}</span>
                </div>
                <div className="flex justify-between rounded-xl border border-[#FFD3AC] bg-[#FFF5EC] px-3 py-2">
                  <span className="font-medium text-[#6E4523]">Partially Implemented</span>
                  <span className="font-bold text-[#2D1E18]">{coverage.partial ?? 0}</span>
                </div>
                <div className="flex justify-between rounded-xl border border-[#EED5BE] bg-[#FAF0E6] px-3 py-2">
                  <span className="font-medium text-[#6E5045]">Not Implemented (No DPI/Auth)</span>
                  <span className="font-bold text-[#2D1E18]">{coverage.not_implemented ?? 0}</span>
                </div>
                <div className="flex justify-between rounded-xl border border-[#FFB5AB] bg-[#FFF0ED] px-3 py-2">
                  <span className="font-medium text-[#7A1E17]">Monitoring Unavailable</span>
                  <span className="font-bold text-[#2D1E18]">{coverage.unavailable ?? 0}</span>
                </div>
              </div>
              <p className="text-[11px] text-[#8B6A5C]">
                Unsupported raw-packet attacks (SYN/UDP/ICMP flood, DNS tunneling) are transparently reported as Not Implemented.
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
