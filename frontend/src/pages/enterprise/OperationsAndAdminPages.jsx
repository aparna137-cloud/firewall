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
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Notification Center & Alert Rules</h2>
          <p className="text-slate-400">
            Deduplicated notifications with acknowledgement tracking and optional Webhook/Email/Syslog channels. Unacknowledged: <strong>{data?.unacknowledged_count ?? 0}</strong>.
          </p>
        </div>
        <div className="flex gap-2">
          <select value={ackFilter} onChange={(e) => setAckFilter(e.target.value)} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
            <option value="all">All Notifications</option>
            <option value="unacknowledged">Unacknowledged</option>
            <option value="acknowledged">Acknowledged</option>
          </select>
          <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
            <option value="all">All Severities</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
      </div>
      {err && <p className="rounded border border-rose-700/60 bg-rose-950/40 px-3 py-2 text-rose-300">{err}</p>}

      {/* Alert History */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
        <table className="w-full text-left">
          <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
            <tr>
              <th className="px-3 py-2.5">Alert</th>
              <th className="px-3 py-2.5">Severity</th>
              <th className="px-3 py-2.5">Channel / Delivery</th>
              <th className="px-3 py-2.5">Time (IST)</th>
              <th className="px-3 py-2.5">Status</th>
              <th className="px-3 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {(data?.notifications || []).map((n) => (
              <tr key={n.id} className="hover:bg-slate-800/30">
                <td className="px-3 py-2.5">
                  <p className="font-semibold text-white">{n.title}</p>
                  <p className="text-slate-400">{n.message}</p>
                </td>
                <td className="px-3 py-2.5"><SeverityPill severity={n.severity} /></td>
                <td className="px-3 py-2.5">
                  <span className="uppercase text-sky-300">{n.channel}</span> ·{' '}
                  <span className={n.delivery_status === 'delivered' ? 'text-emerald-300' : 'text-amber-300'}>{n.delivery_status}</span>
                  {n.delivery_error && <p className="text-[11px] text-rose-300">{n.delivery_error}</p>}
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatIST(n.created_at)}</td>
                <td className="px-3 py-2.5 text-slate-300">
                  {n.acknowledged ? `Ack (${n.acknowledged_by})` : 'Unacknowledged'}
                  {n.escalated ? ' · ESCALATED' : ''}
                </td>
                <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                  {canAck && !n.acknowledged && (
                    <button type="button" onClick={() => acknowledge(n.id)} className="rounded border border-emerald-700/60 px-2 py-1 text-emerald-300">Acknowledge</button>
                  )}
                  {canAck && !n.escalated && (
                    <button type="button" onClick={() => escalate(n.id)} className="rounded border border-amber-700/60 px-2 py-1 text-amber-300">Escalate</button>
                  )}
                </td>
              </tr>
            ))}
            {!(data?.notifications || []).length && (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">No notifications triggered yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Alert Rules */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Configured Alert Rules</h3>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {(data?.alert_rules || []).map((r) => (
            <div key={r.id} className="rounded border border-slate-800 bg-[#090f1d] p-3 flex items-center justify-between gap-2">
              <div>
                <p className="font-semibold text-white">{r.rule_name}</p>
                <p className="text-[11px] text-slate-400">{r.trigger_type} · Min {r.min_severity} · {r.channel.toUpperCase()} · Cooldown {r.cooldown_seconds}s</p>
              </div>
              {canManageRules && (
                <button type="button" onClick={() => toggleRule(r)} className={`rounded border px-2 py-1 ${r.enabled ? 'border-emerald-700/60 text-emerald-300' : 'border-slate-700 text-slate-400'}`}>
                  {r.enabled ? 'Enabled' : 'Disabled'}
                </button>
              )}
            </div>
          ))}
        </div>

        {canManageRules && (
          <form onSubmit={createRule} className="grid grid-cols-1 gap-2 sm:grid-cols-6 border-t border-slate-800 pt-3">
            <input required value={newRule.rule_name} onChange={(e) => setNewRule({ ...newRule, rule_name: e.target.value })} placeholder="Rule name..." className="sm:col-span-2 rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
            <select value={newRule.trigger_type} onChange={(e) => setNewRule({ ...newRule, trigger_type: e.target.value })} className="rounded border border-slate-700 bg-[#090f1d] px-2 py-1.5 text-slate-200">
              <option value="incident_critical">Critical Incident</option>
              <option value="high_severity_event">High-Severity Detection</option>
              <option value="suspicious_burst">Repeated Suspicious Activity</option>
              <option value="policy_change">Policy Change</option>
              <option value="health_warning">Firewall Health Issue</option>
            </select>
            <select value={newRule.channel} onChange={(e) => setNewRule({ ...newRule, channel: e.target.value })} className="rounded border border-slate-700 bg-[#090f1d] px-2 py-1.5 text-slate-200">
              <option value="in_app">In-App</option>
              <option value="webhook">Webhook</option>
              <option value="email">Email (SMTP)</option>
              <option value="syslog">Syslog (UDP 514)</option>
            </select>
            <input value={newRule.target} onChange={(e) => setNewRule({ ...newRule, target: e.target.value })} placeholder="Webhook URL / Email / Host..." className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
            <button type="submit" className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white">Add Alert Rule</button>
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

  if (!health) return <p className="py-10 text-center text-xs text-slate-400">Checking Firewall & Host System Health...</p>;

  const statusCls =
    health.health_status === 'Healthy'
      ? 'border-emerald-700/60 bg-emerald-950/30 text-emerald-300'
      : health.health_status === 'Critical' || health.health_status === 'Offline'
      ? 'border-rose-700/60 bg-rose-950/30 text-rose-300'
      : 'border-amber-700/60 bg-amber-950/30 text-amber-300';

  const res = health.resources || {};
  const tel = health.telemetry || {};

  return (
    <div className="space-y-5 text-xs">
      <div className={`rounded-lg border p-4 flex flex-wrap items-center justify-between gap-3 ${statusCls}`}>
        <div>
          <h2 className="text-base font-bold text-white">Firewall Health: {health.health_status}</h2>
          <p>{health.status_note} (Note: Firewall operational health is independent from blocked attack volume.)</p>
        </div>
        <button type="button" onClick={load} className="rounded border border-current/40 px-3 py-1.5 font-semibold">Refresh Telemetry</button>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <KpiCard label="CPU Utilization" value={res.cpu_percent != null ? `${res.cpu_percent}%` : 'Unavailable'} accent="sky" />
        <KpiCard label="Memory Utilization" value={res.memory?.used_percent != null ? `${res.memory.used_percent}%` : 'Unavailable'} subtitle={res.memory?.total_gb ? `${res.memory.used_gb} / ${res.memory.total_gb} GB` : ''} accent="amber" />
        <KpiCard label="Disk Utilization" value={res.disk?.used_percent != null ? `${res.disk.used_percent}%` : 'Unavailable'} subtitle={res.disk?.free_gb ? `${res.disk.free_gb} GB free` : ''} accent="slate" />
        <KpiCard label="Ingestion Rate (15m)" value={`${tel.ingestion_rate_per_min ?? 0} / min`} subtitle={`${tel.events_last_15m ?? 0} events · ${tel.processing_errors ?? 0} errors`} accent="emerald" />
      </div>

      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Service & Inspection Component Status</h3>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Object.entries(health.services || {}).map(([key, info]) => (
            <div key={key} className="rounded border border-slate-800 bg-[#090f1d] p-3 space-y-1">
              <div className="flex justify-between">
                <span className="font-semibold uppercase text-slate-200">{key.replace(/_/g, ' ')}</span>
                <span className={info.status.includes('Online') || info.status.includes('Healthy') || info.status.includes('Running') || info.status.includes('Active') ? 'text-emerald-300 font-semibold' : 'text-amber-300 font-semibold'}>
                  {info.status}
                </span>
              </div>
              <p className="text-[11px] text-slate-400">{info.detail}</p>
            </div>
          ))}
        </div>
        <p className="text-[11px] text-slate-400">Last Successful Telemetry Update: {formatIST(tel.last_successful_update)}</p>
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
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Administrative Audit Logs</h2>
          <p className="text-slate-400">Records logins, user role changes, firewall policies, blocklist updates, incident workflow changes, and report exports.</p>
        </div>
        <div className="flex gap-2">
          <input value={actor} onChange={(e) => setActor(e.target.value)} placeholder="Filter by admin email..." className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
          <select value={action} onChange={(e) => setAction(e.target.value)} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
            <option value="all">All Actions</option>
            {(data?.available_actions || []).map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        </div>
      </div>

      {err ? (
        <div className="rounded border border-amber-700/60 bg-amber-950/30 p-4 text-amber-200">{err}</div>
      ) : (
        <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
          <table className="w-full text-left">
            <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Timestamp (IST)</th>
                <th className="px-3 py-2.5">Actor & Role</th>
                <th className="px-3 py-2.5">Action</th>
                <th className="px-3 py-2.5">Resource</th>
                <th className="px-3 py-2.5">Details</th>
                <th className="px-3 py-2.5">Source IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(data?.audit_logs || []).map((log) => (
                <tr key={log.id} className="hover:bg-slate-800/30">
                  <td className="px-3 py-2 whitespace-nowrap text-slate-400">{formatIST(log.created_at)}</td>
                  <td className="px-3 py-2">
                    <span className="font-semibold text-white">{log.actor_email}</span>
                    <span className="ml-1.5 text-[11px] text-sky-300">({log.actor_role_label})</span>
                  </td>
                  <td className="px-3 py-2 font-mono text-amber-300">{log.action}</td>
                  <td className="px-3 py-2 text-slate-300">{log.resource_type} #{log.resource_id}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-400 max-w-md truncate" title={JSON.stringify(log.details)}>
                    {JSON.stringify(log.details)}
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-400">{log.source_ip}</td>
                </tr>
              ))}
              {!(data?.audit_logs || []).length && (
                <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">No administrative audit records recorded yet.</td></tr>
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
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2">
        <h3 className="text-sm font-semibold text-white">Enterprise Role-Based Access Control (RBAC)</h3>
        <p className="text-slate-400">Manage Super Administrators, Security Administrators, Security Analysts, and Read-Only Viewers.</p>
        {msg && <p className="text-emerald-300">{msg}</p>}
        {err && <p className="text-amber-300">{err}</p>}
      </div>

      {data && (
        <>
          <form onSubmit={createUser} className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 grid grid-cols-1 gap-2.5 sm:grid-cols-5">
            <input required value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} placeholder="Full name" className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
            <input required type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="Email" className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
            <input required type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="Strong password" className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
            <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
              {(data.roles || []).map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
            </select>
            <button type="submit" className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white">Create User</button>
          </form>

          <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">User</th>
                  <th className="px-3 py-2.5">Role</th>
                  <th className="px-3 py-2.5">Permissions</th>
                  <th className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {(data.users || []).map((u) => (
                  <tr key={u.id}>
                    <td className="px-3 py-2.5">
                      <p className="font-semibold text-white">{u.full_name}</p>
                      <p className="text-slate-400">{u.email}</p>
                    </td>
                    <td className="px-3 py-2.5">
                      <select
                        value={u.role}
                        disabled={u.id === user?.id}
                        onChange={(e) => changeRole(u.id, e.target.value)}
                        className="rounded border border-slate-700 bg-[#090f1d] px-2 py-1 text-slate-200 disabled:opacity-50"
                      >
                        {(data.roles || []).map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
                      </select>
                    </td>
                    <td className="px-3 py-2.5 text-[11px] text-slate-400 max-w-md">{(u.permissions || []).join(', ')}</td>
                    <td className="px-3 py-2.5 text-right">
                      {u.id !== user?.id && (
                        <button type="button" onClick={() => removeUser(u.id)} className="rounded border border-rose-700/60 px-2.5 py-1 text-rose-300">Remove</button>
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
