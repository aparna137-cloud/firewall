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
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Network &amp; Connection Monitoring</h2>
          <p className="text-[#6E5045]">
            Live open HTTPS Proxy tunnels + active OS sockets, separating Network Layer (IPv4/IPv6/ICMP), Transport Layer (TCP/UDP), and Application Layer. Socket port 443 is never claimed as inspected HTTPS without WAF Proxy inspection.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            placeholder="Search host, IP, process, port..."
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
          />
          <select value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] outline-none focus:border-[#E39A7B]">
            <option value="all">All Active Sources</option>
            <option value="events">WAF Engine &amp; Proxy Logs</option>
            <option value="sockets">Windows Socket Monitor &amp; Tunnels</option>
          </select>
          <select value={protocol} onChange={(e) => { setProtocol(e.target.value); setPage(1); }} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] outline-none focus:border-[#E39A7B]">
            <option value="all">All Protocols</option>
            {protocols.map((p) => <option key={p.protocol} value={p.protocol}>{p.protocol} ({p.layer})</option>)}
          </select>
        </div>
      </div>

      {/* Active Connections Right Now */}
      <div className="rounded-2xl border border-[#FFD3AC] bg-[#FFFDF9] p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-[#2D1E18]">
              Active Connections Right Now ({activeConns.length})
            </h3>
            <p className="text-[11px] text-[#7C5C4E]">
              Live open HTTPS CONNECT tunnels in WAF Proxy (e.g. active browser tabs/WebSockets) and active ESTABLISHED host OS sockets. Auto-refreshes every 3s.
            </p>
          </div>
          <button type="button" onClick={load} className="rounded-xl border border-[#E39A7B] bg-[#FAF0E6] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/60 transition cursor-pointer">
            Refresh Now
          </button>
        </div>
        <div className="overflow-x-auto max-h-72 overflow-y-auto rounded-xl border border-[#F3DFCE]">
          <table className="w-full text-left">
            <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045] sticky top-0">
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
            <tbody className="divide-y divide-[#F3DFCE]">
              {activeConns.map((ev) => (
                <tr key={`act-${ev.id}`} onClick={() => setSelected(ev)} className="cursor-pointer hover:bg-[#FFF5EC]">
                  <td className="px-3 py-2 font-mono text-[#2D1E18]">{ev.source_ip}:{ev.source_port ?? '*'}</td>
                  <td className="px-3 py-2 font-mono font-semibold text-[#7A3519]">{ev.destination_ip}:{ev.destination_port ?? '*'}</td>
                  <td className="px-3 py-2 text-[#5C4339]">{ev.network_protocol} / {ev.transport_protocol}</td>
                  <td className="px-3 py-2 text-[#2D1E18]">{ev.application_protocol !== 'Unknown' ? ev.application_protocol : ev.application}</td>
                  <td className="px-3 py-2 font-semibold text-[#6D4C12]">{ev.connection_state}</td>
                  <td className="px-3 py-2 text-[#5C4339]">{ev.origin_source}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.timestamp)}</td>
                </tr>
              ))}
              {!activeConns.length && (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-[#8B6A5C]">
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
          <div key={layer} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 space-y-2.5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
            <h3 className="text-sm font-bold text-[#2D1E18]">{layer}</h3>
            <div className="space-y-2">
              {protocols.filter((p) => p.layer === layer).map((p) => (
                <div key={p.protocol} className="rounded-xl border border-[#F3DFCE] bg-[#FAF0E6]/65 p-3 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[#7A3519]">{p.protocol} <span className="font-mono font-normal text-[#8B6A5C]">({p.port_label})</span></span>
                    <span className="rounded-full bg-[#FFD3AC]/60 px-2 py-0.5 font-bold text-[#2D1E18]">{p.observed_count}</span>
                  </div>
                  <p className="text-[11px] text-[#6E5045]">{p.note}</p>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Connection Events History Table */}
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] overflow-x-auto shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="border-b border-[#EED5BE] px-4 py-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#2D1E18]">All Connection Records ({data?.live_traffic?.total ?? 0})</h3>
          <span className="text-[#7C5C4E]">Page {data?.live_traffic?.page || 1} of {data?.live_traffic?.total_pages || 1}</span>
        </div>
        <table className="w-full text-left">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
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
          <tbody className="divide-y divide-[#F3DFCE]">
            {items.map((ev) => (
              <tr key={ev.id} onClick={() => setSelected(ev)} className="cursor-pointer hover:bg-[#FFF5EC]">
                <td className="px-3 py-2 font-mono text-[#2D1E18]">{ev.source_ip}:{ev.source_port ?? '*'}</td>
                <td className="px-3 py-2 font-mono text-[#7A3519]">{ev.destination_ip}:{ev.destination_port ?? '*'}</td>
                <td className="px-3 py-2 text-[#5C4339]">{ev.network_protocol || 'IPv4'}</td>
                <td className="px-3 py-2 text-[#5C4339]">{ev.transport_protocol || ev.protocol}</td>
                <td className="px-3 py-2 text-[#5C4339]">
                  {ev.application_protocol === 'Unknown' && ev.application_hint ? (
                    <span className="text-[#8B6A5C]" title="Socket port hint only — payload not inspected">{ev.application_hint}</span>
                  ) : (
                    ev.application_protocol || 'Unknown'
                  )}
                </td>
                <td className="px-3 py-2 text-[#5C4339]">{ev.application || 'Unknown'}</td>
                <td className="px-3 py-2 uppercase text-[#7C5C4E]">{ev.direction} · {ev.connection_state || 'N/A'}</td>
                <td className="px-3 py-2 font-semibold text-[#7A1E17]">{ev.firewall_action}</td>
                <td className="px-3 py-2 text-[#5C4339]">{ev.source_component || ev.origin_source}</td>
                <td className="px-3 py-2 whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.timestamp)}</td>
              </tr>
            ))}
            {!items.length && (
              <tr>
                <td colSpan={10} className="px-4 py-8 text-center text-[#967568]">No connection events recorded for this filter.</td>
              </tr>
            )}
          </tbody>
        </table>
        <div className="flex items-center justify-between border-t border-[#EED5BE] px-4 py-2.5 text-[#7C5C4E]">
          <span>Showing {items.length} of {data?.live_traffic?.total || 0}</span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={(data?.live_traffic?.page || 1) <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1 font-medium text-[#2D1E18] disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={(data?.live_traffic?.page || 1) >= (data?.live_traffic?.total_pages || 1)}
              onClick={() => setPage((p) => p + 1)}
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1 font-medium text-[#2D1E18] disabled:opacity-40"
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
    if (st === 'Fully Implemented') return 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]';
    if (st === 'Partially Implemented') return 'border-[#FFD3AC] bg-[#FFD3AC]/45 text-[#6E4523]';
    if (st === 'Monitoring Unavailable') return 'border-[#E06D60] bg-[#FFB5AB]/40 text-[#7A1E17]';
    return 'border-[#E6CBB3] bg-[#FAF0E6] text-[#7C5C4E]';
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">WAF Monitoring &amp; Attack Detection Matrix (23 Categories)</h2>
          <p className="text-[#6E5045]">
            Explicitly separates implemented detection methods from unmonitored packet/authentication capabilities. Categories without implemented sensors are never marked protected.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {groups.map((g) => (
            <button
              key={g}
              type="button"
              onClick={() => setGroupFilter(g)}
              className={`rounded-xl border px-3 py-1.5 font-semibold transition cursor-pointer ${
                groupFilter === g
                  ? 'border-[#E39A7B] bg-[#E39A7B] text-[#2D1E18]'
                  : 'border-[#E6CBB3] bg-[#FAF0E6] text-[#6E5045] hover:bg-[#FFD3AC]/40'
              }`}
            >
              {g === 'all' ? 'All 23 Categories' : g}
            </button>
          ))}
        </div>
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] overflow-x-auto shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <table className="w-full text-left">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
            <tr>
              <th className="px-3 py-2.5">Attack Category</th>
              <th className="px-3 py-2.5">Protocol / OSI</th>
              <th className="px-3 py-2.5">Implementation Status</th>
              <th className="px-3 py-2.5">Detection Method &amp; Threshold</th>
              <th className="px-3 py-2.5">Detections</th>
              <th className="px-3 py-2.5">Severity / Conf</th>
              <th className="px-3 py-2.5">Last Detected (IST)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F3DFCE]">
            {visible.map((m) => (
              <tr
                key={m.attack_type}
                onClick={() => m.latest_event && setSelected(m.latest_event)}
                className={m.latest_event ? 'cursor-pointer hover:bg-[#FFF5EC]' : 'hover:bg-[#FAF0E6]/40'}
              >
                <td className="px-3 py-2.5">
                  <p className="font-bold text-[#2D1E18]">{m.attack_type}</p>
                  <p className="text-[11px] text-[#7C5C4E]">{m.description}</p>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <p className="font-mono font-semibold text-[#7A3519]">{m.protocol}</p>
                  <p className="text-[11px] text-[#8B6A5C]">{m.osi_layer}</p>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${badgeForStatus(m.implementation_status)}`}>
                    {m.implementation_status}
                  </span>
                </td>
                <td className="px-3 py-2.5 max-w-xs">
                  <p className="text-[#2D1E18]">{m.detection_method}</p>
                  <p className="text-[11px] text-[#7C5C4E]">{m.supported ? m.threshold : m.coverage_note}</p>
                </td>
                <td className="px-3 py-2.5 font-bold text-[#2D1E18]">{m.supported ? m.detected_count : 'N/A'}</td>
                <td className="px-3 py-2.5">
                  <div className="flex items-center gap-1.5">
                    <SeverityPill severity={m.severity} />
                    <span className="text-[#7C5C4E]">{m.confidence ? `${Math.round(m.confidence * 100)}%` : '-'}</span>
                  </div>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap text-[#8B6A5C]">{m.last_detected ? formatIST(m.last_detected) : 'Never'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <EnterpriseEventModal event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
