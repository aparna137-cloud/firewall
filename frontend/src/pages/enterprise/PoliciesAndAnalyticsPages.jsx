import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { formatIST } from '../../utils/time';
import {
  ConfirmActionModal,
  SEVERITY_COLORS,
  SimpleBarChart,
  SimpleDonutChart,
  SimpleLineChart,
  TimeRangeControls,
} from '../../components/enterprise/Common';

export function FirewallPoliciesPage() {
  const { user } = useAuth();
  const canManage = (user?.permissions || []).includes('manage_firewall') || ['admin', 'super_admin'].includes(user?.role);

  const [config, setConfig] = useState(null);
  const [rules, setRules] = useState([]);
  const [recs, setRecs] = useState([]);
  const [confirmToggle, setConfirmToggle] = useState(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const load = async () => {
    const [fw, rc] = await Promise.all([
      apiRequest('/api/firewall/settings'),
      apiRequest('/api/recommendations'),
    ]);
    setConfig(fw.config);
    setRules(fw.rules || []);
    setRecs(rc.recommendations || []);
  };

  useEffect(() => {
    load().catch((e) => setErr(e.message));
  }, []);

  const confirmRuleToggle = async () => {
    if (!confirmToggle) return;
    setErr('');
    try {
      await apiRequest(`/api/firewall/rules/${confirmToggle.id}`, {
        method: 'PATCH',
        body: { enabled: !confirmToggle.enabled },
      });
      setMsg(`Rule ${confirmToggle.rule_code} ${!confirmToggle.enabled ? 'enabled' : 'disabled'} (logged to Audit Logs).`);
      await load();
    } catch (e) {
      setErr(e.message);
    } finally {
      setConfirmToggle(null);
    }
  };

  const handleRecDecision = async (id, decision) => {
    await apiRequest(`/api/recommendations/${id}/decision`, { method: 'POST', body: { decision } });
    await load();
  };

  const mode = config?.mode || 'blocking';

  return (
    <div className="space-y-5 text-xs">
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2">
        <h2 className="text-base font-bold text-white">Firewall Policy & Enforcement Management</h2>
        <p className="text-slate-400">
          Separates <strong>Active Enforcement</strong> (WAF Engine & Proxy in {mode.toUpperCase()} mode) from <strong>Passive Observation</strong> (Windows Socket Monitor generates alerts only without dropping kernel sockets).
        </p>
        {msg && <p className="rounded border border-emerald-700/60 bg-emerald-950/40 px-3 py-1.5 text-emerald-300">{msg}</p>}
        {err && <p className="rounded border border-rose-700/60 bg-rose-950/40 px-3 py-1.5 text-rose-300">{err}</p>}
      </div>

      {/* Security Rules Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
        <table className="w-full text-left">
          <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
            <tr>
              <th className="px-3 py-2.5">Rule ID / Name</th>
              <th className="px-3 py-2.5">Scope (Src → Dst / Proto / Port)</th>
              <th className="px-3 py-2.5">Enforcement Component & Action</th>
              <th className="px-3 py-2.5">Priority / Severity</th>
              <th className="px-3 py-2.5">Status</th>
              <th className="px-3 py-2.5">Owner & Modified</th>
              {canManage && <th className="px-3 py-2.5 text-right">Control</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {rules.map((r, idx) => (
              <tr key={r.id} className="hover:bg-slate-800/30">
                <td className="px-3 py-2.5">
                  <p className="font-mono font-bold text-sky-300">{r.rule_code}</p>
                  <p className="text-white font-semibold">{r.name}</p>
                  <p className="text-[11px] text-slate-400">{r.description}</p>
                </td>
                <td className="px-3 py-2.5 font-mono text-slate-300">
                  Any → Protected Web ({r.target_field}) · HTTP/HTTPS · 80/443/8080
                </td>
                <td className="px-3 py-2.5">
                  <span className="font-semibold text-white">{mode === 'blocking' ? 'Block' : 'Alert / Monitor'}</span>
                  <p className="text-[11px] text-slate-400">Enforcer: WAF Engine & Proxy</p>
                </td>
                <td className="px-3 py-2.5 uppercase text-slate-300">#{idx + 1} · {r.severity}</td>
                <td className="px-3 py-2.5">
                  <span className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${r.enabled ? 'border-emerald-700/60 bg-emerald-950/50 text-emerald-300' : 'border-slate-700 bg-slate-900 text-slate-400'}`}>
                    {r.enabled ? 'Enabled' : 'Disabled'}
                  </span>
                </td>
                <td className="px-3 py-2.5 text-slate-400">
                  {r.is_custom ? 'Organization Admin' : 'Built-In OWASP CRS'} · {formatIST(r.created_at)}
                </td>
                {canManage && (
                  <td className="px-3 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => setConfirmToggle(r)}
                      className="rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                    >
                      {r.enabled ? 'Disable' : 'Enable'}
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pending Recommendations */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2.5">
        <h3 className="text-sm font-semibold text-white">Policy Change Recommendations ({recs.length})</h3>
        {recs.map((rec) => (
          <div key={rec.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#090f1d] p-3">
            <div>
              <p className="font-semibold text-white">{rec.title} <span className="text-slate-400">({rec.status})</span></p>
              <p className="text-slate-400">{rec.reason}</p>
            </div>
            {canManage && rec.status === 'pending' && (
              <div className="flex gap-2">
                <button type="button" onClick={() => handleRecDecision(rec.id, 'approve')} className="rounded bg-emerald-600 px-2.5 py-1 font-semibold text-white">Approve Block</button>
                <button type="button" onClick={() => handleRecDecision(rec.id, 'reject')} className="rounded border border-slate-700 px-2.5 py-1 text-slate-300">Reject</button>
              </div>
            )}
          </div>
        ))}
        {!recs.length && <p className="text-slate-500">No policy recommendations queued.</p>}
      </div>

      <ConfirmActionModal
        open={Boolean(confirmToggle)}
        title={`${confirmToggle?.enabled ? 'Disable' : 'Enable'} rule ${confirmToggle?.rule_code}?`}
        message="Modifying an active WAF security rule will be written to the immutable Audit Log."
        danger={Boolean(confirmToggle?.enabled)}
        onConfirm={confirmRuleToggle}
        onCancel={() => setConfirmToggle(null)}
      />
    </div>
  );
}

export function SecurityAnalyticsPage({ onDrillEvents }) {
  const [timeRange, setTimeRange] = useState('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [charts, setCharts] = useState({});

  useEffect(() => {
    const params = new URLSearchParams({ time_range: timeRange, start_date: startDate, end_date: endDate, page_size: '50' });
    apiRequest(`/api/attack-monitoring/overview?${params.toString()}`)
      .then((res) => setCharts(res.charts || {}))
      .catch(() => {});
  }, [timeRange, startDate, endDate]);

  const ruleRows = charts.top_triggered_rules || [];

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Enterprise Security Analytics (12 Real-Data Views)</h2>
          <p className="text-slate-400">All charts strictly reflect live stored telemetry. Click elements to drill down into Unified Events.</p>
        </div>
        <TimeRangeControls
          timeRange={timeRange}
          startDate={startDate}
          endDate={endDate}
          onChangeRange={setTimeRange}
          onChangeStart={setStartDate}
          onChangeEnd={setEndDate}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <SimpleLineChart title="1. Security Events Over Time" subtitle="All inspected traffic and events" data={charts.security_events_over_time || []} />
        <SimpleLineChart title="2. Confirmed Attacks Over Time" subtitle="Verified rule/exploit matches" data={charts.confirmed_attacks_over_time || []} />
        <SimpleDonutChart
          title="3. Events by Severity"
          subtitle="Critical, High, Medium, Low distribution"
          slices={(charts.events_by_severity || []).map((s) => ({ ...s, color: SEVERITY_COLORS[s.label]?.hex }))}
          onSliceClick={(sev) => onDrillEvents({ severity: sev, timeRange })}
        />
        <SimpleBarChart title="4. Events by Protocol" subtitle="HTTP, HTTPS, TCP, UDP breakdown" items={charts.events_by_protocol || []} barClass="bg-sky-500" onBarClick={(p) => onDrillEvents({ protocol: p, timeRange })} />
        <SimpleBarChart title="5. Events by Attack Category" subtitle="Detected threat classifications" items={charts.events_by_attack_category || []} barClass="bg-rose-500" onBarClick={(a) => onDrillEvents({ attackType: a, timeRange })} />
        <SimpleDonutChart
          title="6. Blocked vs Allowed Connections"
          subtitle="Firewall enforcement ratios"
          slices={[
            { label: 'Blocked / Dropped', count: charts.blocked_vs_allowed?.[0]?.count || 0, color: '#22c55e' },
            { label: 'Allowed', count: charts.blocked_vs_allowed?.[1]?.count || 0, color: '#64748b' },
            { label: 'Alerted / Logged', count: charts.blocked_vs_allowed?.[2]?.count || 0, color: '#eab308' },
          ]}
        />
        <SimpleBarChart title="7. Top Source IP Addresses" subtitle="Clients generating highest alerts/traffic" items={charts.top_source_ips || []} barClass="bg-orange-500" onBarClick={(ip) => onDrillEvents({ sourceIp: ip, timeRange })} />
        <SimpleBarChart title="8. Most Targeted Hosts" subtitle="Destinations targeted most frequently" items={charts.top_targeted_ips || []} barClass="bg-amber-500" onBarClick={(tgt) => onDrillEvents({ destinationIp: tgt, timeRange })} />
        <SimpleLineChart title="9. Traffic Volume Over Time (Bytes)" subtitle="Measured payload/log volume over time" data={charts.traffic_volume_over_time || []} />
        <SimpleBarChart title="10. Detection Confidence Distribution" subtitle="High / Moderate / Low confidence bands" items={charts.confidence_distribution || []} barClass="bg-indigo-500" />
        <SimpleBarChart title="11. Top Triggered Firewall Rules" subtitle="Most matched CRS, Proxy & Socket rules" items={ruleRows} barClass="bg-cyan-500" />
        <SimpleBarChart title="12. Incident Resolution Trends" subtitle="Correlated incidents by workflow status" items={charts.incident_resolution_trends || []} barClass="bg-emerald-500" />
      </div>
    </div>
  );
}
