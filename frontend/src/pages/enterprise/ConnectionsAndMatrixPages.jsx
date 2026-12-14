import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { formatIST } from '../../utils/time';
import { EnterpriseEventModal, SeverityPill } from '../../components/enterprise/Common';

export function ConnectionMonitoringPage() {
  const [data, setData] = useState(null);
  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('all');
  const [source, setSource] = useState('all');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(null);

  const load = () =>
    apiRequest(
      `/api/attack-monitoring/overview?search=${encodeURIComponent(search)}&protocol=${encodeURIComponent(protocol)}&source=${source}&page=${page}&page_size=50`
    )
      .then(setData)
      .catch(() => {});

  useEffect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [search, protocol, source, page]);

  const protocols = data?.connection_protocols || [];
  const activeConns = data?.active_connections || [];
  const items = data?.live_traffic?.items || [];

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Detailed Connection Monitoring</h2>
          <p className="text-slate-400">
            Live open HTTPS Proxy tunnels + active OS sockets, separating Network Layer (IPv4/IPv6/ICMP), Transport Layer (TCP/UDP), and Application Layer. Socket port 443 is never claimed as inspected HTTPS without WAF Proxy inspection.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            placeholder="Search host, IP, process, port..."
            className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200"
          />
          <select value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
            <option value="all">All Active Sources</option>
            <option value="events">WAF Engine & Proxy Logs</option>
            <option value="sockets">Windows Socket Monitor & Tunnels</option>
          </select>
          <select value={protocol} onChange={(e) => { setProtocol(e.target.value); setPage(1); }} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
            <option value="all">All Protocols</option>
            {protocols.map((p) => <option key={p.protocol} value={p.protocol}>{p.protocol} ({p.layer})</option>)}
          </select>
        </div>
      </div>

      {/* Active Connections Right Now (Live Proxy Tunnels + ESTABLISHED Host Sockets) */}
      <div className="rounded-lg border border-sky-800/60 bg-[#0d1526] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Active Connections Right Now ({activeConns.length})
            </h3>
            <p className="text-[11px] text-slate-400">
              Live open HTTPS CONNECT tunnels in WAF Proxy (e.g. active browser tabs/WebSockets) and active ESTABLISHED host OS sockets. Auto-refreshes every 3s.
            </p>
          </div>
          <button type="button" onClick={load} className="rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800">
            Refresh Now
          </button>
        </div>
        <div className="overflow-x-auto max-h-72 overflow-y-auto">
          <table className="w-full text-left">
            <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400 sticky top-0">
              <tr>
                <th className="px-3 py-2">Source IP : Port</th>
                <th className="px-3 py-2">Destination / Host : Port</th>
                <th className="px-3 py-2">Net / Transport</th>
                <th className="px-3 py-2">App / Process</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2">Monitoring Source</th>
                <th className="px-3 py-2">Started / Observed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {activeConns.map((ev) => (
                <tr key={`act-${ev.id}`} onClick={() => setSelected(ev)} className="cursor-pointer hover:bg-slate-800/40">
                  <td className="px-3 py-2 font-mono text-slate-200">{ev.source_ip}:{ev.source_port ?? '*'}</td>
                  <td className="px-3 py-2 font-mono text-emerald-300">{ev.destination_ip}:{ev.destination_port ?? '*'}</td>
                  <td className="px-3 py-2 text-slate-300">{ev.network_protocol} / {ev.transport_protocol}</td>
                  <td className="px-3 py-2 text-slate-200">{ev.application_protocol !== 'Unknown' ? ev.application_protocol : ev.application}</td>
                  <td className="px-3 py-2 font-semibold text-sky-300">{ev.connection_state}</td>
                  <td className="px-3 py-2 text-slate-300">{ev.origin_source}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-slate-400">{formatIST(ev.timestamp)}</td>
                </tr>
              ))}
              {!activeConns.length && (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                    No active open proxy tunnels or ESTABLISHED sockets match your current filter. (Ensure Windows Proxy 127.0.0.1:8080 is enabled for browser traffic, or open new tabs/pages.)
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Layer-Separated Protocol Matrix */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        {['Network Layer', 'Transport Layer', 'Application Layer'].map((layer) => (
          <div key={layer} className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2.5">
            <h3 className="text-sm font-semibold text-white">{layer}</h3>
            <div className="space-y-2">
              {protocols.filter((p) => p.layer === layer).map((p) => (
                <div key={p.protocol} className="rounded border border-slate-800 bg-[#090f1d] p-2.5 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-sky-300">{p.protocol} <span className="font-mono font-normal text-slate-400">({p.port_label})</span></span>
                    <span className="font-semibold text-white">{p.observed_count}</span>
                  </div>
                  <p className="text-[11px] text-slate-400">{p.note}</p>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Connection Events History & Sockets Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
        <div className="border-b border-slate-800 px-4 py-2.5 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">All Connection Records ({data?.live_traffic?.total ?? 0})</h3>
          <span className="text-slate-400">Page {data?.live_traffic?.page || 1} of {data?.live_traffic?.total_pages || 1}</span>
        </div>
        <table className="w-full text-left">
          <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
            <tr>
              <th className="px-3 py-2.5">Source IP : Port</th>
              <th className="px-3 py-2.5">Destination : Port</th>
              <th className="px-3 py-2.5">Network</th>
              <th className="px-3 py-2.5">Transport</th>
              <th className="px-3 py-2.5">App Protocol</th>
              <th className="px-3 py-2.5">Application</th>
              <th className="px-3 py-2.5">Dir / State</th>
              <th className="px-3 py-2.5">Action</th>
              <th className="px-3 py-2.5">Monitoring Source</th>
              <th className="px-3 py-2.5">Time (IST)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {items.map((ev) => (
              <tr key={ev.id} onClick={() => setSelected(ev)} className="cursor-pointer hover:bg-slate-800/40">
                <td className="px-3 py-2 font-mono text-slate-200">{ev.source_ip}:{ev.source_port ?? '*'}</td>
                <td className="px-3 py-2 font-mono text-sky-300">{ev.destination_ip}:{ev.destination_port ?? '*'}</td>
                <td className="px-3 py-2 text-slate-300">{ev.network_protocol || 'IPv4'}</td>
                <td className="px-3 py-2 text-slate-300">{ev.transport_protocol || ev.protocol}</td>
                <td className="px-3 py-2 text-slate-300">
                  {ev.application_protocol === 'Unknown' && ev.application_hint ? (
                    <span className="text-slate-400" title="Socket port hint only — payload not inspected">{ev.application_hint}</span>
                  ) : (
                    ev.application_protocol || 'Unknown'
                  )}
                </td>
                <td className="px-3 py-2 text-slate-300">{ev.application || 'Unknown'}</td>
                <td className="px-3 py-2 uppercase text-slate-400">{ev.direction} · {ev.connection_state || 'N/A'}</td>
                <td className="px-3 py-2 font-semibold text-rose-300">{ev.firewall_action}</td>
                <td className="px-3 py-2 text-slate-300">{ev.source_component || ev.origin_source}</td>
                <td className="px-3 py-2 whitespace-nowrap text-slate-400">{formatIST(ev.timestamp)}</td>
              </tr>
            ))}
            {!items.length && (
              <tr>
                <td colSpan={10} className="px-4 py-8 text-center text-slate-500">No connection events recorded for this filter.</td>
              </tr>
            )}
          </tbody>
        </table>
        <div className="flex items-center justify-between border-t border-slate-800 px-4 py-2.5 text-slate-400">
          <span>Showing {items.length} of {data?.live_traffic?.total || 0}</span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={(data?.live_traffic?.page || 1) <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-slate-700 px-3 py-1 text-slate-200 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={(data?.live_traffic?.page || 1) >= (data?.live_traffic?.total_pages || 1)}
              onClick={() => setPage((p) => p + 1)}
              className="rounded border border-slate-700 px-3 py-1 text-slate-200 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      <EnterpriseEventModal event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

export function DetectionMatrixPage() {
  const [data, setData] = useState(null);
  const [groupFilter, setGroupFilter] = useState('all');
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    apiRequest('/api/attack-monitoring/overview?page_size=50').then(setData).catch(() => {});
  }, []);

  const matrix = data?.enterprise_matrix || [];
  const groups = ['all', 'Web Application Attacks', 'Network Attacks', 'Application & Authentication Attacks'];
  const visible = groupFilter === 'all' ? matrix : matrix.filter((m) => m.category_group === groupFilter);

  const badgeForStatus = (st) => {
    if (st === 'Fully Implemented') return 'border-emerald-600/50 bg-emerald-950/60 text-emerald-300';
    if (st === 'Partially Implemented') return 'border-amber-600/50 bg-amber-950/60 text-amber-300';
    if (st === 'Monitoring Unavailable') return 'border-rose-600/50 bg-rose-950/60 text-rose-300';
    return 'border-slate-700 bg-slate-900 text-slate-400';
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Enterprise Intrusion Detection & Attack Matrix (23 Categories)</h2>
          <p className="text-slate-400">
            Explicitly separates implemented detection methods from unmonitored packet/authentication capabilities. Categories without implemented sensors are never marked protected.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {groups.map((g) => (
            <button
              key={g}
              type="button"
              onClick={() => setGroupFilter(g)}
              className={`rounded border px-2.5 py-1 font-semibold ${
                groupFilter === g ? 'border-sky-500 bg-sky-600 text-white' : 'border-slate-700 bg-[#090f1d] text-slate-300'
              }`}
            >
              {g === 'all' ? 'All 23 Categories' : g}
            </button>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
        <table className="w-full text-left">
          <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
            <tr>
              <th className="px-3 py-2.5">Attack Category</th>
              <th className="px-3 py-2.5">Protocol / OSI</th>
              <th className="px-3 py-2.5">Implementation Status</th>
              <th className="px-3 py-2.5">Detection Method & Threshold</th>
              <th className="px-3 py-2.5">Detections</th>
              <th className="px-3 py-2.5">Severity / Conf</th>
              <th className="px-3 py-2.5">Last Detected (IST)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {visible.map((m) => (
              <tr
                key={m.attack_type}
                onClick={() => m.latest_event && setSelected(m.latest_event)}
                className={m.latest_event ? 'cursor-pointer hover:bg-slate-800/40' : 'hover:bg-slate-800/20'}
              >
                <td className="px-3 py-2.5">
                  <p className="font-semibold text-white">{m.attack_type}</p>
                  <p className="text-[11px] text-slate-400">{m.description}</p>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <p className="font-mono text-sky-300">{m.protocol}</p>
                  <p className="text-[11px] text-slate-400">{m.osi_layer}</p>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <span className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${badgeForStatus(m.implementation_status)}`}>
                    {m.implementation_status}
                  </span>
                </td>
                <td className="px-3 py-2.5 max-w-xs">
                  <p className="text-slate-200">{m.detection_method}</p>
                  <p className="text-[11px] text-slate-400">{m.supported ? m.threshold : m.coverage_note}</p>
                </td>
                <td className="px-3 py-2.5 font-bold text-white">{m.supported ? m.detected_count : 'N/A'}</td>
                <td className="px-3 py-2.5">
                  <div className="flex items-center gap-1.5">
                    <SeverityPill severity={m.severity} />
                    <span className="text-slate-400">{m.confidence ? `${Math.round(m.confidence * 100)}%` : '-'}</span>
                  </div>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{m.last_detected ? formatIST(m.last_detected) : 'Never'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <EnterpriseEventModal event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
