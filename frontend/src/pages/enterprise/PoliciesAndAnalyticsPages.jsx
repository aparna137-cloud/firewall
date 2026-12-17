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
  const [confirmDelete, setConfirmDelete] = useState(null);
  const [newRule, setNewRule] = useState({
    rule_code: '',
    name: '',
    category: 'Custom',
    pattern: '',
    target_field: 'any',
    severity: 'high',
    description: '',
  });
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

  const handleAddRule = async (e) => {
    e.preventDefault();
    setErr('');
    setMsg('');
    try {
      await apiRequest('/api/firewall/rules', { method: 'POST', body: newRule });
      setMsg(`Custom firewall rule ${newRule.rule_code} created and activated.`);
      setNewRule({
        rule_code: '',
        name: '',
        category: 'Custom',
        pattern: '',
        target_field: 'any',
        severity: 'high',
        description: '',
      });
      await load();
    } catch (e2) {
      setErr(e2.message);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDelete) return;
    setErr('');
    try {
      await apiRequest(`/api/firewall/rules/${confirmDelete.id}`, { method: 'DELETE' });
      setMsg(`Custom rule ${confirmDelete.rule_code} removed.`);
      await load();
    } catch (e) {
      setErr(e.message);
    } finally {
      setConfirmDelete(null);
    }
  };

  const handleRecDecision = async (id, decision) => {
    await apiRequest(`/api/recommendations/${id}/decision`, { method: 'POST', body: { decision } });
    await load();
  };

  const mode = config?.mode || 'blocking';

  return (
    <div className="space-y-5 text-xs">
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-2 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold text-[#2D1E18]">Firewall Management &amp; Policy Rules</h2>
          <span className={`rounded-full border px-3 py-1 font-semibold uppercase ${mode === 'blocking' ? 'border-[#E39A7B] bg-[#FFD3AC]/50 text-[#6E4523]' : 'border-[#DBB06B] bg-[#FDF6E7] text-[#6D4C12]'}`}>
            Current Mode: {mode}
          </span>
        </div>
        <p className="text-[#6E5045]">
          Separates <strong>Active Enforcement</strong> (WAF Engine &amp; Proxy in {mode.toUpperCase()} mode) from <strong>Passive Observation</strong> (Windows Socket Monitor generates alerts only without dropping kernel sockets).
        </p>
        {msg && <p className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-3.5 py-2 font-medium text-[#5C3D0E]">{msg}</p>}
        {err && <p className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3.5 py-2 font-medium text-[#7A1E17]">{err}</p>}
      </div>

      {/* Add Firewall Rule Interface */}
      {canManage && (
        <form onSubmit={handleAddRule} className="rounded-2xl border border-[#FFD3AC] bg-[#FFFDF9] p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
          <h3 className="text-sm font-bold text-[#2D1E18]">Add Custom Inspection Rule</h3>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
            <input
              required
              value={newRule.rule_code}
              onChange={(e) => setNewRule({ ...newRule, rule_code: e.target.value })}
              placeholder="Rule ID (e.g. CUST-101)"
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <input
              required
              value={newRule.name}
              onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
              placeholder="Rule Name"
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <input
              required
              value={newRule.pattern}
              onChange={(e) => setNewRule({ ...newRule, pattern: e.target.value })}
              placeholder="Regex Pattern"
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 font-mono text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <select
              value={newRule.target_field}
              onChange={(e) => setNewRule({ ...newRule, target_field: e.target.value })}
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            >
              <option value="any">Target: Any</option>
              <option value="uri">URI</option>
              <option value="query">Query</option>
              <option value="body">Body</option>
              <option value="headers">Headers</option>
            </select>
            <select
              value={newRule.severity}
              onChange={(e) => setNewRule({ ...newRule, severity: e.target.value })}
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            >
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
            <button type="submit" className="rounded-xl bg-[#E39A7B] px-4 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] transition cursor-pointer">
              Add Rule
            </button>
          </div>
        </form>
      )}

      {/* Security Rules Table */}
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] overflow-x-auto shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <table className="w-full text-left">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
            <tr>
              <th className="px-3 py-2.5">Rule ID / Name</th>
              <th className="px-3 py-2.5">Scope (Src → Dst / Proto / Port)</th>
              <th className="px-3 py-2.5">Enforcement Component &amp; Action</th>
              <th className="px-3 py-2.5">Priority / Severity</th>
              <th className="px-3 py-2.5">Status</th>
              <th className="px-3 py-2.5">Owner &amp; Modified</th>
              {canManage && <th className="px-3 py-2.5 text-right">Control</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F3DFCE]">
            {rules.map((r, idx) => (
              <tr key={r.id} className="hover:bg-[#FFF5EC]">
                <td className="px-3 py-2.5">
                  <p className="font-mono font-bold text-[#9E4F30]">{r.rule_code}</p>
                  <p className="font-semibold text-[#2D1E18]">{r.name}</p>
                  <p className="text-[11px] text-[#7C5C4E]">{r.description}</p>
                </td>
                <td className="px-3 py-2.5 font-mono text-[#5C4339]">
                  Any → Protected Web ({r.target_field}) · HTTP/HTTPS · 80/443/8080
                </td>
                <td className="px-3 py-2.5">
                  <span className="font-bold text-[#2D1E18]">{mode === 'blocking' ? 'Block' : 'Alert / Monitor'}</span>
                  <p className="text-[11px] text-[#7C5C4E]">Enforcer: WAF Engine &amp; Proxy</p>
                </td>
                <td className="px-3 py-2.5 uppercase font-medium text-[#5C4339]">#{idx + 1} · {r.severity}</td>
                <td className="px-3 py-2.5">
                  <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${r.enabled ? 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]' : 'border-[#E6CBB3] bg-[#FAF0E6] text-[#8B6A5C]'}`}>
                    {r.enabled ? 'Enabled' : 'Disabled'}
                  </span>
                </td>
                <td className="px-3 py-2.5 text-[#7C5C4E]">
                  {r.is_custom ? 'Organization Admin' : 'Built-In OWASP CRS'} · {formatIST(r.created_at)}
                </td>
                {canManage && (
                  <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => setConfirmToggle(r)}
                      className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/60 transition cursor-pointer"
                    >
                      {r.enabled ? 'Disable' : 'Enable'}
                    </button>
                    {r.is_custom && (
                      <button
                        type="button"
                        onClick={() => setConfirmDelete(r)}
                        className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-2.5 py-1 font-semibold text-[#7A1E17] hover:bg-[#FFB5AB]/60 transition cursor-pointer"
                      >
                        Delete
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pending Recommendations */}
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-2.5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <h3 className="text-sm font-bold text-[#2D1E18]">Policy Change Recommendations ({recs.length})</h3>
        {recs.map((rec) => (
          <div key={rec.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#F3DFCE] bg-[#FAF0E6]/65 p-3">
            <div>
              <p className="font-bold text-[#2D1E18]">{rec.title} <span className="font-normal text-[#7C5C4E]">({rec.status})</span></p>
              <p className="text-[#6E5045]">{rec.reason}</p>
            </div>
            {canManage && rec.status === 'pending' && (
              <div className="flex gap-2">
                <button type="button" onClick={() => handleRecDecision(rec.id, 'approve')} className="rounded-xl bg-[#E39A7B] px-3 py-1.5 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">Approve Block</button>
                <button type="button" onClick={() => handleRecDecision(rec.id, 'reject')} className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 font-medium text-[#5C4339] hover:bg-[#FAF0E6] cursor-pointer">Reject</button>
              </div>
            )}
          </div>
        ))}
        {!recs.length && <p className="text-[#967568]">No policy recommendations queued.</p>}
      </div>

      <ConfirmActionModal
        open={Boolean(confirmToggle)}
        title={`${confirmToggle?.enabled ? 'Disable' : 'Enable'} rule ${confirmToggle?.rule_code}?`}
        message="Modifying an active WAF security rule will be written to the immutable Audit Log."
        danger={Boolean(confirmToggle?.enabled)}
        onConfirm={confirmRuleToggle}
        onCancel={() => setConfirmToggle(null)}
      />

      <ConfirmActionModal
        open={Boolean(confirmDelete)}
        title={`Delete custom rule ${confirmDelete?.rule_code}?`}
        message="This permanently removes the custom rule from your organization's firewall policy."
        danger
        confirmLabel="Delete Rule"
        onConfirm={handleConfirmDelete}
        onCancel={() => setConfirmDelete(null)}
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
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Security Analytics (12 Real-Data Charts)</h2>
          <p className="text-[#6E5045]">All charts strictly reflect live stored telemetry. Click elements to drill down into Security Logs.</p>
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
        <SimpleBarChart title="4. Events by Protocol" subtitle="HTTP, HTTPS, TCP, UDP breakdown" items={charts.events_by_protocol || []} barColorHex="#E39A7B" onBarClick={(p) => onDrillEvents({ protocol: p, timeRange })} />
        <SimpleBarChart title="5. Events by Attack Category" subtitle="Detected threat classifications" items={charts.events_by_attack_category || []} barColorHex="#FFB5AB" onBarClick={(a) => onDrillEvents({ attackType: a, timeRange })} />
        <SimpleDonutChart
          title="6. Blocked vs Allowed Connections"
          subtitle="Firewall enforcement ratios"
          slices={[
            { label: 'Blocked / Dropped', count: charts.blocked_vs_allowed?.[0]?.count || 0, color: '#FFB5AB' },
            { label: 'Allowed', count: charts.blocked_vs_allowed?.[1]?.count || 0, color: '#DBB06B' },
            { label: 'Alerted / Logged', count: charts.blocked_vs_allowed?.[2]?.count || 0, color: '#FFD3AC' },
          ]}
        />
        <SimpleBarChart title="7. Top Source IP Addresses" subtitle="Clients generating highest alerts/traffic" items={charts.top_source_ips || []} barColorHex="#E39A7B" onBarClick={(ip) => onDrillEvents({ sourceIp: ip, timeRange })} />
        <SimpleBarChart title="8. Most Targeted Hosts" subtitle="Destinations targeted most frequently" items={charts.top_targeted_ips || []} barColorHex="#DBB06B" onBarClick={(tgt) => onDrillEvents({ destinationIp: tgt, timeRange })} />
        <SimpleLineChart title="9. Traffic Volume Over Time (Bytes)" subtitle="Measured payload/log volume over time" data={charts.traffic_volume_over_time || []} />
        <SimpleBarChart title="10. Detection Confidence Distribution" subtitle="High / Moderate / Low confidence bands" items={charts.confidence_distribution || []} barColorHex="#FFD3AC" />
        <SimpleBarChart title="11. Top Triggered Firewall Rules" subtitle="Most matched CRS, Proxy & Socket rules" items={ruleRows} barColorHex="#E39A7B" />
        <SimpleBarChart title="12. Incident Resolution Trends" subtitle="Correlated incidents by workflow status" items={charts.incident_resolution_trends || []} barColorHex="#DBB06B" />
      </div>
    </div>
  );
}
