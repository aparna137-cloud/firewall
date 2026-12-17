import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { formatIST } from '../../utils/time';
import { KpiCard, SeverityPill } from '../../components/enterprise/Common';

export function NotificationsPage() {
  const { user } = useAuth();
  const perms = user?.permissions || [];
  const isAdmin = ['admin', 'super_admin'].includes(user?.role);
  const canManageRules = isAdmin || perms.includes('manage_policies');
  const canAck = isAdmin || perms.includes('manage_notifications');

  const [data, setData] = useState(null);
  const [ackFilter, setAckFilter] = useState('all');
  const [sevFilter, setSevFilter] = useState('all');
  const [newRule, setNewRule] = useState({ rule_name: '', trigger_type: 'high_severity_event', min_severity: 'HIGH', channel: 'in_app', target: '', cooldown_seconds: 300 });
  const [err, setErr] = useState('');

  const load = async () => {
    const res = await apiRequest(`/api/notifications?acknowledged=${ackFilter}&severity=${sevFilter}`);
    setData(res);
  };

  useEffect(() => {
    load().catch((e) => setErr(e.message));
  }, [ackFilter, sevFilter]);

  const acknowledge = async (id) => {
    await apiRequest(`/api/notifications/${id}/acknowledge`, { method: 'POST' });
    await load();
  };

  const escalate = async (id) => {
    await apiRequest(`/api/notifications/${id}/escalate`, { method: 'POST' });
    await load();
  };

  const toggleRule = async (r) => {
    await apiRequest(`/api/alert-rules/${r.id}`, { method: 'PATCH', body: { enabled: !r.enabled } });
    await load();
  };

  const createRule = async (e) => {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/alert-rules', { method: 'POST', body: newRule });
      setNewRule({ rule_name: '', trigger_type: 'high_severity_event', min_severity: 'HIGH', channel: 'in_app', target: '', cooldown_seconds: 300 });
      await load();
    } catch (ex) {
      setErr(ex.message);
    }
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Security Alerts &amp; Notification Center</h2>
          <p className="text-[#6E5045]">
            Deduplicated notifications with acknowledgement tracking and optional Webhook/Email/Syslog channels. Unacknowledged: <strong className="text-[#7A1E17]">{data?.unacknowledged_count ?? 0}</strong>.
          </p>
        </div>
        <div className="flex gap-2">
          <select value={ackFilter} onChange={(e) => setAckFilter(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18]">
            <option value="all">All Notifications</option>
            <option value="unacknowledged">Unacknowledged</option>
            <option value="acknowledged">Acknowledged</option>
          </select>
          <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18]">
            <option value="all">All Severities</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
      </div>
      {err && <p className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3 py-2 text-[#7A1E17]">{err}</p>}

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] overflow-x-auto shadow-sm">
        <table className="w-full text-left">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
            <tr>
              <th className="px-3 py-2.5">Alert</th>
              <th className="px-3 py-2.5">Severity</th>
              <th className="px-3 py-2.5">Channel / Delivery</th>
              <th className="px-3 py-2.5">Time (IST)</th>
              <th className="px-3 py-2.5">Status</th>
              <th className="px-3 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F3DFCE]">
            {(data?.notifications || []).map((n) => (
              <tr key={n.id} className="hover:bg-[#FFF5EC]">
                <td className="px-3 py-2.5">
                  <p className="font-bold text-[#2D1E18]">{n.title}</p>
                  <p className="text-[#6E5045]">{n.message}</p>
                </td>
                <td className="px-3 py-2.5"><SeverityPill severity={n.severity} /></td>
                <td className="px-3 py-2.5">
                  <span className="uppercase font-semibold text-[#7A3519]">{n.channel}</span> ·{' '}
                  <span className={n.delivery_status === 'delivered' ? 'font-medium text-[#5C3D0E]' : 'text-[#9E4F30]'}>{n.delivery_status}</span>
                  {n.delivery_error && <p className="text-[11px] text-[#7A1E17]">{n.delivery_error}</p>}
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap text-[#8B6A5C]">{formatIST(n.created_at)}</td>
                <td className="px-3 py-2.5 text-[#5C4339]">
                  {n.acknowledged ? `Ack (${n.acknowledged_by})` : 'Unacknowledged'}
                  {n.escalated ? ' · ESCALATED' : ''}
                </td>
                <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                  {canAck && !n.acknowledged && (
                    <button type="button" onClick={() => acknowledge(n.id)} className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-2.5 py-1 font-semibold text-[#5C3D0E] cursor-pointer">Acknowledge</button>
                  )}
                  {canAck && !n.escalated && (
                    <button type="button" onClick={() => escalate(n.id)} className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/40 px-2.5 py-1 font-semibold text-[#6E4523] cursor-pointer">Escalate</button>
                  )}
                </td>
              </tr>
            ))}
            {!(data?.notifications || []).length && (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-[#967568]">No notifications triggered yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
        <h3 className="text-sm font-bold text-[#2D1E18]">Configured Alert Rules</h3>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {(data?.alert_rules || []).map((r) => (
            <div key={r.id} className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-3 flex items-center justify-between gap-2">
              <div>
                <p className="font-bold text-[#2D1E18]">{r.rule_name}</p>
                <p className="text-[11px] text-[#7C5C4E]">{r.trigger_type} · Min {r.min_severity} · {r.channel.toUpperCase()} · Cooldown {r.cooldown_seconds}s</p>
              </div>
              {canManageRules && (
                <button type="button" onClick={() => toggleRule(r)} className={`rounded-xl border px-2.5 py-1 font-semibold cursor-pointer ${r.enabled ? 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]' : 'border-[#E6CBB3] bg-[#FFFDF9] text-[#8B6A5C]'}`}>
                  {r.enabled ? 'Enabled' : 'Disabled'}
                </button>
              )}
            </div>
          ))}
        </div>

        {canManageRules && (
          <form onSubmit={createRule} className="grid grid-cols-1 gap-2 sm:grid-cols-6 border-t border-[#F3DFCE] pt-3">
            <input required value={newRule.rule_name} onChange={(e) => setNewRule({ ...newRule, rule_name: e.target.value })} placeholder="Rule name..." className="sm:col-span-2 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]" />
            <select value={newRule.trigger_type} onChange={(e) => setNewRule({ ...newRule, trigger_type: e.target.value })} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-2.5 py-2 text-[#2D1E18]">
              <option value="incident_critical">Critical Incident</option>
              <option value="high_severity_event">High-Severity Detection</option>
              <option value="suspicious_burst">Repeated Suspicious Activity</option>
              <option value="policy_change">Policy Change</option>
              <option value="health_warning">Firewall Health Issue</option>
            </select>
            <select value={newRule.channel} onChange={(e) => setNewRule({ ...newRule, channel: e.target.value })} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-2.5 py-2 text-[#2D1E18]">
              <option value="in_app">In-App</option>
              <option value="webhook">Webhook</option>
              <option value="email">Email (SMTP)</option>
              <option value="syslog">Syslog (UDP 514)</option>
            </select>
            <input value={newRule.target} onChange={(e) => setNewRule({ ...newRule, target: e.target.value })} placeholder="Webhook URL / Email / Host..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]" />
            <button type="submit" className="rounded-xl bg-[#E39A7B] px-3 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">Add Alert Rule</button>
          </form>
        )}
      </div>
    </div>
  );
}

export function SystemHealthPage() {
  const [health, setHealth] = useState(null);

  const load = () => apiRequest('/api/system/health-dashboard').then(setHealth).catch(() => {});
  useEffect(() => {
    load();
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, []);

  if (!health) return <p className="py-10 text-center text-xs text-[#6E5045]">Checking Firewall &amp; Host System Health...</p>;

  const statusCls =
    health.health_status === 'Healthy'
      ? 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]'
      : health.health_status === 'Critical' || health.health_status === 'Offline'
      ? 'border-[#E06D60] bg-[#FFB5AB]/35 text-[#7A1E17]'
      : 'border-[#E39A7B] bg-[#FFD3AC]/40 text-[#6E4523]';

  const res = health.resources || {};
  const tel = health.telemetry || {};

  return (
    <div className="space-y-5 text-xs">
      <div className={`rounded-2xl border p-5 flex flex-wrap items-center justify-between gap-3 ${statusCls}`}>
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Firewall Health: {health.health_status}</h2>
          <p>{health.status_note} (Note: Firewall operational health is independent from blocked attack volume.)</p>
        </div>
        <button type="button" onClick={load} className="rounded-xl border border-current/30 bg-[#FFFDF9]/80 px-3.5 py-1.5 font-semibold cursor-pointer">Refresh Telemetry</button>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <KpiCard label="CPU Utilization" value={res.cpu_percent != null ? `${res.cpu_percent}%` : 'Unavailable'} accent="peach" />
        <KpiCard label="Memory Utilization" value={res.memory?.used_percent != null ? `${res.memory.used_percent}%` : 'Unavailable'} subtitle={res.memory?.total_gb ? `${res.memory.used_gb} / ${res.memory.total_gb} GB` : ''} accent="sand" />
        <KpiCard label="Disk Utilization" value={res.disk?.used_percent != null ? `${res.disk.used_percent}%` : 'Unavailable'} subtitle={res.disk?.free_gb ? `${res.disk.free_gb} GB free` : ''} accent="terracotta" />
        <KpiCard label="Ingestion Rate (15m)" value={`${tel.ingestion_rate_per_min ?? 0} / min`} subtitle={`${tel.events_last_15m ?? 0} events · ${tel.processing_errors ?? 0} errors`} accent="sand" />
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
        <h3 className="text-sm font-bold text-[#2D1E18]">Service &amp; Inspection Component Status</h3>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Object.entries(health.services || {}).map(([key, info]) => (
            <div key={key} className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-3.5 space-y-1">
              <div className="flex justify-between">
                <span className="font-bold uppercase text-[#2D1E18]">{key.replace(/_/g, ' ')}</span>
                <span className={info.status.includes('Online') || info.status.includes('Healthy') || info.status.includes('Running') || info.status.includes('Active') ? 'text-[#5C3D0E] font-bold' : 'text-[#9E4F30] font-bold'}>
                  {info.status}
                </span>
              </div>
              <p className="text-[11px] text-[#6E5045]">{info.detail}</p>
            </div>
          ))}
        </div>
        <p className="text-[11px] text-[#8B6A5C]">Last Successful Telemetry Update: {formatIST(tel.last_successful_update)}</p>
      </div>
    </div>
  );
}

export function AuditLogsPage() {
  const [data, setData] = useState(null);
  const [action, setAction] = useState('all');
  const [actor, setActor] = useState('');
  const [err, setErr] = useState('');

  useEffect(() => {
    apiRequest(`/api/audit-logs?action=${encodeURIComponent(action)}&actor=${encodeURIComponent(actor)}`)
      .then((res) => { setData(res); setErr(''); })
      .catch((e) => setErr(e.message));
  }, [action, actor]);

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Administrative Audit Logs</h2>
          <p className="text-[#6E5045]">Records logins, user role changes, firewall policies, blocklist updates, incident workflow changes, and report exports.</p>
        </div>
        <div className="flex gap-2">
          <input value={actor} onChange={(e) => setActor(e.target.value)} placeholder="Filter by admin email..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18]" />
          <select value={action} onChange={(e) => setAction(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18]">
            <option value="all">All Actions</option>
            {(data?.available_actions || []).map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        </div>
      </div>

      {err ? (
        <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 p-4 text-[#7A1E17]">{err}</div>
      ) : (
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] overflow-x-auto shadow-sm">
          <table className="w-full text-left">
            <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
              <tr>
                <th className="px-3 py-2.5">Timestamp (IST)</th>
                <th className="px-3 py-2.5">Actor &amp; Role</th>
                <th className="px-3 py-2.5">Action</th>
                <th className="px-3 py-2.5">Resource</th>
                <th className="px-3 py-2.5">Details</th>
                <th className="px-3 py-2.5">Source IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F3DFCE]">
              {(data?.audit_logs || []).map((log) => (
                <tr key={log.id} className="hover:bg-[#FFF5EC]">
                  <td className="px-3 py-2 whitespace-nowrap text-[#8B6A5C]">{formatIST(log.created_at)}</td>
                  <td className="px-3 py-2">
                    <span className="font-bold text-[#2D1E18]">{log.actor_email}</span>
                    <span className="ml-1.5 text-[11px] font-medium text-[#7A3519]">({log.actor_role_label})</span>
                  </td>
                  <td className="px-3 py-2 font-mono font-semibold text-[#6D4C12]">{log.action}</td>
                  <td className="px-3 py-2 text-[#5C4339]">{log.resource_type} #{log.resource_id}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-[#7C5C4E] max-w-md truncate" title={JSON.stringify(log.details)}>
                    {JSON.stringify(log.details)}
                  </td>
                  <td className="px-3 py-2 font-mono text-[#6E5045]">{log.source_ip}</td>
                </tr>
              ))}
              {!(data?.audit_logs || []).length && (
                <tr><td colSpan={6} className="px-4 py-8 text-center text-[#967568]">No administrative audit records recorded yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function UserRbacPanel() {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [form, setForm] = useState({ full_name: '', email: '', password: '', role: 'security_analyst' });
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const load = async () => {
    const res = await apiRequest('/api/users');
    setData(res);
  };

  useEffect(() => {
    load().catch((e) => setErr(e.message));
  }, []);

  const createUser = async (e) => {
    e.preventDefault();
    setErr('');
    setMsg('');
    try {
      await apiRequest('/api/users', { method: 'POST', body: form });
      setForm({ full_name: '', email: '', password: '', role: 'security_analyst' });
      setMsg('User created with RBAC permissions.');
      await load();
    } catch (ex) {
      setErr(ex.message);
    }
  };

  const changeRole = async (uid, role) => {
    setErr('');
    try {
      await apiRequest(`/api/users/${uid}/role`, { method: 'PATCH', body: { role } });
      await load();
    } catch (ex) {
      setErr(ex.message);
    }
  };

  const removeUser = async (uid) => {
    setErr('');
    try {
      await apiRequest(`/api/users/${uid}`, { method: 'DELETE' });
      await load();
    } catch (ex) {
      setErr(ex.message);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-2 shadow-sm">
        <h3 className="text-sm font-bold text-[#2D1E18]">Enterprise Role-Based Access Control (RBAC)</h3>
        <p className="text-[#6E5045]">Manage Super Administrators, Security Administrators, Security Analysts, and Read-Only Viewers.</p>
        {msg && <p className="font-medium text-[#5C3D0E]">{msg}</p>}
        {err && <p className="font-medium text-[#7A1E17]">{err}</p>}
      </div>

      {data && (
        <>
          <form onSubmit={createUser} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 grid grid-cols-1 gap-2.5 sm:grid-cols-5 shadow-sm">
            <input required value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} placeholder="Full name" className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]" />
            <input required type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="Email" className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]" />
            <input required type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="Strong password" className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]" />
            <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]">
              {(data.roles || []).map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
            </select>
            <button type="submit" className="rounded-xl bg-[#E39A7B] px-3 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">Create User</button>
          </form>

          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] overflow-x-auto shadow-sm">
            <table className="w-full text-left">
              <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
                <tr>
                  <th className="px-3 py-2.5">User</th>
                  <th className="px-3 py-2.5">Role</th>
                  <th className="px-3 py-2.5">Permissions</th>
                  <th className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F3DFCE]">
                {(data.users || []).map((u) => (
                  <tr key={u.id} className="hover:bg-[#FFF5EC]">
                    <td className="px-3 py-2.5">
                      <p className="font-bold text-[#2D1E18]">{u.full_name}</p>
                      <p className="text-[#7C5C4E]">{u.email}</p>
                    </td>
                    <td className="px-3 py-2.5">
                      <select
                        value={u.role}
                        disabled={u.id === user?.id}
                        onChange={(e) => changeRole(u.id, e.target.value)}
                        className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-2.5 py-1 text-[#2D1E18] disabled:opacity-50"
                      >
                        {(data.roles || []).map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
                      </select>
                    </td>
                    <td className="px-3 py-2.5 text-[11px] text-[#7C5C4E] max-w-md">{(u.permissions || []).join(', ')}</td>
                    <td className="px-3 py-2.5 text-right">
                      {u.id !== user?.id && (
                        <button type="button" onClick={() => removeUser(u.id)} className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-2.5 py-1 font-semibold text-[#7A1E17] cursor-pointer">Remove</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
