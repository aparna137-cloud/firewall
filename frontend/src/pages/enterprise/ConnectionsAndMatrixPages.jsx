import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { formatIST } from '../../utils/time';
import { EnterpriseEventModal, SeverityPill } from '../../components/enterprise/Common';

function TrafficScopeSection({ section, accent, badgeLabel, onSelectRow }) {
  const [viewMode, setViewMode] = useState('active');
  const activeRows = section?.active_connections || [];
  const recentRows = section?.recent_traffic || [];
  const rows = viewMode === 'active' ? activeRows : recentRows;

  const borderMap = {
    self: 'border-[#E6CBB3]',
    lan: 'border-[#DBB06B]',
    internet: 'border-[#E39A7B]',
  };
  const pillMap = {
    self: 'border-[#E6CBB3] bg-[#FAF0E6] text-[#5C4339]',
    lan: 'border-[#DBB06B] bg-[#FDF6E7] text-[#6D4C12]',
    internet: 'border-[#E39A7B] bg-[#FFF5EC] text-[#7A3519]',
  };

  return (
    <div className={`rounded-2xl border ${borderMap[accent] || 'border-[#EED5BE]'} bg-[#FFFDF9] p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wide ${pillMap[accent] || pillMap.self}`}>
              {badgeLabel}
            </span>
            <h3 className="text-sm font-bold text-[#2D1E18]">{section?.title}</h3>
          </div>
          <p className="text-[11px] text-[#7C5C4E]">{section?.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg border border-[#F3DFCE] bg-[#FAF0E6] px-2.5 py-1 text-[11px] font-semibold text-[#2D1E18]">
            Active: {section?.active_count ?? 0}
          </span>
          <span className="rounded-lg border border-[#F3DFCE] bg-[#FAF0E6] px-2.5 py-1 text-[11px] font-semibold text-[#5C4339]">
            Total: {section?.total_count ?? 0}
          </span>
          {(section?.blocked_count ?? 0) > 0 && (
            <span className="rounded-lg border border-[#FFB5AB] bg-[#FFF0ED] px-2.5 py-1 text-[11px] font-semibold text-[#7A1E17]">
              Blocked: {section.blocked_count}
            </span>
          )}
          <div className="inline-flex rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('active')}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition cursor-pointer ${
                viewMode === 'active' ? 'bg-[#FFD3AC] text-[#2D1E18]' : 'text-[#6E5045] hover:text-[#2D1E18]'
              }`}
            >
              Active ({activeRows.length})
            </button>
            <button
              type="button"
              onClick={() => setViewMode('all')}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition cursor-pointer ${
                viewMode === 'all' ? 'bg-[#FFD3AC] text-[#2D1E18]' : 'text-[#6E5045] hover:text-[#2D1E18]'
              }`}
            >
              All Traffic ({recentRows.length})
            </button>
          </div>
        </div>
      </div>

      <div className="overflow-x-auto max-h-72 overflow-y-auto rounded-xl border border-[#F3DFCE]">
        <table className="w-full text-left">
          <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045] sticky top-0">
            <tr>
              <th className="px-3 py-2">Source IP : Port</th>
              <th className="px-3 py-2">Destination / Host : Port</th>
              <th className="px-3 py-2">DNS / Readable Name</th>
              <th className="px-3 py-2">Net / Transport</th>
              <th className="px-3 py-2">App / Process</th>
              <th className="px-3 py-2">Dir / State</th>
              <th className="px-3 py-2">Action</th>
              <th className="px-3 py-2">Monitoring Source</th>
              <th className="px-3 py-2">Observed (IST)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F3DFCE]">
            {rows.map((ev) => (
              <tr key={`${accent}-${viewMode}-${ev.id}`} onClick={() => onSelectRow(ev)} className="cursor-pointer hover:bg-[#FFF5EC]">
                <td className="px-3 py-2 font-mono text-[#2D1E18]">{ev.source_ip}:{ev.source_port ?? '*'}</td>
                <td className="px-3 py-2 font-mono font-semibold text-[#7A3519]">{ev.destination_ip}:{ev.destination_port ?? '*'}</td>
                <td
                  className="px-3 py-2 font-medium text-[#2D1E18]"
                  title={[
                    ev.destination_host_info?.ptr ? `PTR: ${ev.destination_host_info.ptr}` : '',
                    ev.destination_host_info?.tls_cn ? `TLS: ${ev.destination_host_info.tls_cn}` : '',
                    ev.destination_host_info?.org ? `Org: ${ev.destination_host_info.org}` : '',
                    ev.destination_host_info?.country ? `Country: ${ev.destination_host_info.country}` : '',
                    ev.source_dns ? `Source: ${ev.source_dns}` : '',
                  ]
                    .filter(Boolean)
                    .join(' | ')}
                >
                  {ev.destination_dns || '-'}
                </td>
                <td className="px-3 py-2 text-[#5C4339]">{ev.network_protocol || 'IPv4'} / {ev.transport_protocol || ev.protocol}</td>
                <td className="px-3 py-2 text-[#2D1E18]">
                  {ev.application_protocol && ev.application_protocol !== 'Unknown' ? ev.application_protocol : ev.application || 'Unknown'}
                </td>
                <td className="px-3 py-2 uppercase text-[#6D4C12] font-semibold">
                  {ev.direction} · {ev.connection_state || 'N/A'}
                </td>
                <td className="px-3 py-2 font-semibold text-[#7A1E17]">{ev.firewall_action}</td>
                <td className="px-3 py-2 text-[#5C4339]">{ev.source_component || ev.origin_source}</td>
                <td className="px-3 py-2 whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.timestamp)}</td>
              </tr>
            ))}
            {!rows.length && (
              <tr>
                <td colSpan={9} className="px-4 py-6 text-center text-[#8B6A5C]">
                  No {viewMode === 'active' ? 'active connections' : 'traffic records'} in this section for the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ConnectionMonitoringPage() {
  const [data, setData] = useState(null);
  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('all');
  const [source, setSource] = useState('all');
  const [activeSectionTab, setActiveSectionTab] = useState('all');
  const [selected, setSelected] = useState(null);

  const load = () =>
    apiRequest(
      `/api/attack-monitoring/overview?search=${encodeURIComponent(search)}&protocol=${encodeURIComponent(protocol)}&source=${source}&page=1&page_size=200`
    )
      .then(setData)
      .catch(() => {});

  useEffect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [search, protocol, source]);

  const protocols = data?.connection_protocols || [];
  const sections = data?.network_traffic_sections || {
    self: {
      key: 'self',
      title: 'Device Connected to Itself',
      subtitle: 'Loopback (127.0.0.1 / ::1), localhost IPC, and local host listeners.',
      active_count: 0,
      total_count: 0,
      blocked_count: 0,
      active_connections: [],
      recent_traffic: [],
    },
    lan: {
      key: 'lan',
      title: 'Device Connected to LAN / WLAN',
      subtitle: 'Local network peers, Wi-Fi / Ethernet router & private subnet traffic (RFC1918 / link-local).',
      active_count: 0,
      total_count: 0,
      blocked_count: 0,
      active_connections: [],
      recent_traffic: [],
    },
    internet: {
      key: 'internet',
      title: 'Device Connected to Internet',
      subtitle: 'External public IPv4/IPv6 WAN connections, websites, and open HTTPS proxy tunnels.',
      active_count: 0,
      total_count: 0,
      blocked_count: 0,
      active_connections: [],
      recent_traffic: [],
    },
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Network &amp; Connection Monitoring (3 Traffic Zones)</h2>
          <p className="text-[#6E5045]">
            Live traffic separated into Device-to-Self (Loopback), Device-to-LAN/WLAN, and Device-to-Internet. Auto-refreshes every 3s.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search host, IP, process, port..."
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
          />
          <select value={source} onChange={(e) => setSource(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] outline-none focus:border-[#E39A7B]">
            <option value="all">All Active Sources</option>
            <option value="events">WAF Engine &amp; Proxy Logs</option>
            <option value="sockets">Windows Socket Monitor &amp; Tunnels</option>
          </select>
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] outline-none focus:border-[#E39A7B]">
            <option value="all">All Protocols</option>
            {protocols.map((p) => <option key={p.protocol} value={p.protocol}>{p.protocol} ({p.layer})</option>)}
          </select>
          <button type="button" onClick={load} className="rounded-xl border border-[#E39A7B] bg-[#FAF0E6] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/60 transition cursor-pointer">
            Refresh Now
          </button>
        </div>
      </div>

      {/* 3-Zone Traffic Summary Selector */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <button
          type="button"
          onClick={() => setActiveSectionTab('all')}
          className={`rounded-2xl border p-4 text-left transition cursor-pointer ${
            activeSectionTab === 'all'
              ? 'border-[#E39A7B] bg-gradient-to-br from-[#FFFDF9] to-[#FFF2E5] shadow-sm'
              : 'border-[#EED5BE] bg-[#FFFDF9] hover:border-[#E39A7B]'
          }`}
        >
          <p className="text-[11px] font-semibold uppercase tracking-wide text-[#6E5045]">All 3 Traffic Sections</p>
          <p className="mt-1.5 text-xl font-bold text-[#2D1E18]">
            {(sections.self?.active_count || 0) + (sections.lan?.active_count || 0) + (sections.internet?.active_count || 0)} Active
          </p>
          <p className="mt-0.5 text-[11px] text-[#8B6A5C]">
            {(sections.self?.total_count || 0) + (sections.lan?.total_count || 0) + (sections.internet?.total_count || 0)} total records
          </p>
        </button>

        {[
          { key: 'self', label: '1. Device → Itself', hint: 'Loopback & Localhost' },
          { key: 'lan', label: '2. Device → LAN / WLAN', hint: 'Private & Wi-Fi Peers' },
          { key: 'internet', label: '3. Device → Internet', hint: 'Public WAN & Proxy' },
        ].map((card) => {
          const sec = sections[card.key] || {};
          const selectedCard = activeSectionTab === card.key;
          return (
            <button
              key={card.key}
              type="button"
              onClick={() => setActiveSectionTab(selectedCard ? 'all' : card.key)}
              className={`rounded-2xl border p-4 text-left transition cursor-pointer ${
                selectedCard
                  ? 'border-[#E39A7B] bg-gradient-to-br from-[#FFFDF9] to-[#FFF2E5] shadow-sm'
                  : 'border-[#EED5BE] bg-[#FFFDF9] hover:border-[#E39A7B]'
              }`}
            >
              <p className="text-[11px] font-semibold uppercase tracking-wide text-[#6E5045]">{card.label}</p>
              <p className="mt-1.5 text-xl font-bold text-[#2D1E18]">{sec.active_count ?? 0} Active</p>
              <p className="mt-0.5 text-[11px] text-[#8B6A5C]">
                {sec.total_count ?? 0} total · {card.hint}
              </p>
            </button>
          );
        })}
      </div>

      {/* Section 1: Device Connected to Itself */}
      {(activeSectionTab === 'all' || activeSectionTab === 'self') && (
        <TrafficScopeSection
          section={sections.self}
          accent="self"
          badgeLabel="Section 1 · Self / Loopback"
          onSelectRow={setSelected}
        />
      )}

      {/* Section 2: Device Connected to LAN / WLAN */}
      {(activeSectionTab === 'all' || activeSectionTab === 'lan') && (
        <TrafficScopeSection
          section={sections.lan}
          accent="lan"
          badgeLabel="Section 2 · LAN / WLAN"
          onSelectRow={setSelected}
        />
      )}

      {/* Section 3: Device Connected to Internet */}
      {(activeSectionTab === 'all' || activeSectionTab === 'internet') && (
        <TrafficScopeSection
          section={sections.internet}
          accent="internet"
          badgeLabel="Section 3 · Internet / WAN"
          onSelectRow={setSelected}
        />
      )}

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
