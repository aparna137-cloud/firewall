import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { formatIST } from '../../utils/time';
import { SeverityPill } from '../../components/enterprise/Common';

export function NetworkDiscoveryPage({ onSelectHost }) {
  const [data, setData] = useState(null);
  const [search, setSearch] = useState('');

  useEffect(() => {
    apiRequest(`/api/discovery/hosts?search=${encodeURIComponent(search)}`).then(setData).catch(() => {});
  }, [search]);

  const hosts = data?.hosts || [];
  const edges = data?.network_map?.edges || [];
  const nodes = data?.network_map?.nodes || [];

  // Build simple deterministic SVG relationship map centered around local host
  const width = 760;
  const height = 270;
  const cx = width / 2;
  const cy = height / 2;
  const centerKey = nodes.find((n) => n.host_key === '127.0.0.1')?.host_key || nodes[0]?.host_key;
  const peers = nodes.filter((n) => n.host_key !== centerKey).slice(0, 10);
  const posMap = { [centerKey]: { x: cx, y: cy } };
  peers.forEach((p, idx) => {
    const angle = (idx / Math.max(1, peers.length)) * Math.PI * 2;
    posMap[p.host_key] = {
      x: cx + Math.cos(angle) * 240,
      y: cy + Math.sin(angle) * 95,
    };
  });

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Network Discovery & Host Topology</h2>
          <p className="text-slate-400">{data?.discovery_note}</p>
        </div>
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter IP, hostname, app..."
          className="rounded border border-slate-700 bg-[#090f1d] px-3 py-1.5 text-slate-200"
        />
      </div>

      {/* Host-Event Relationship Map */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2">
        <h3 className="text-sm font-semibold text-white">Host Relationship Map (Click any node to inspect Host Profile)</h3>
        {!nodes.length ? (
          <p className="py-10 text-center text-slate-500">No host connections observed yet.</p>
        ) : (
          <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-64 rounded border border-slate-800 bg-[#090f1d]">
            {edges.map((e, i) => {
              const p1 = posMap[e.source];
              const p2 = posMap[e.target];
              if (!p1 || !p2) return null;
              return (
                <line
                  key={i}
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={e.attacks > 0 ? '#ef4444' : '#334155'}
                  strokeWidth={e.attacks > 0 ? '2' : '1.2'}
                >
                  <title>{`${e.source} -> ${e.target}: ${e.events} events (${e.attacks} alerts)`}</title>
                </line>
              );
            })}
            {[centerKey, ...peers.map((p) => p.host_key)].filter(Boolean).map((key) => {
              const pt = posMap[key];
              const hostObj = nodes.find((n) => n.host_key === key);
              if (!pt || !hostObj) return null;
              const isRisky = hostObj.attack_count > 0;
              return (
                <g key={key} onClick={() => onSelectHost(key)} className="cursor-pointer">
                  <circle
                    cx={pt.x}
                    cy={pt.y}
                    r={key === centerKey ? 20 : 13}
                    fill={key === centerKey ? '#0284c7' : isRisky ? '#991b1b' : '#1e293b'}
                    stroke={isRisky ? '#f87171' : '#38bdf8'}
                    strokeWidth="2"
                  />
                  <text x={pt.x} y={pt.y + (key === centerKey ? 32 : 24)} textAnchor="middle" fill="#cbd5e1" fontSize="10">
                    {key.length > 22 ? `${key.slice(0, 20)}..` : key}
                  </text>
                </g>
              );
            })}
          </svg>
        )}
      </div>

      {/* Discovered Hosts Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0d1526] overflow-x-auto">
        <table className="w-full text-left">
          <thead className="border-b border-slate-800 bg-[#090f1d] uppercase text-slate-400">
            <tr>
              <th className="px-3 py-2.5">Host / IP</th>
              <th className="px-3 py-2.5">Hostname / Device</th>
              <th className="px-3 py-2.5">MAC / OS</th>
              <th className="px-3 py-2.5">Open Ports & Services</th>
              <th className="px-3 py-2.5">Events / Risk</th>
              <th className="px-3 py-2.5">Status</th>
              <th className="px-3 py-2.5">Last Seen (IST)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {hosts.map((h) => (
              <tr key={h.host_key} onClick={() => onSelectHost(h.host_key)} className="cursor-pointer hover:bg-slate-800/40">
                <td className="px-3 py-2.5 font-mono font-semibold text-sky-300">{h.ip_address}</td>
                <td className="px-3 py-2.5">
                  <p className="text-white">{h.hostname}</p>
                  <p className="text-[11px] text-slate-400">{h.device_type}</p>
                </td>
                <td className="px-3 py-2.5 text-slate-300">
                  <p>MAC: {h.mac_address}</p>
                  <p className="text-[11px] text-slate-400">OS: {h.os_name}</p>
                </td>
                <td className="px-3 py-2.5 font-mono text-slate-300">
                  {h.open_ports?.length ? h.open_ports.slice(0, 8).join(', ') : 'None Observed'}
                  {h.services?.length > 0 && <p className="font-sans text-[11px] text-slate-400">{h.services.join(', ')}</p>}
                </td>
                <td className="px-3 py-2.5">
                  <div className="flex items-center gap-2">
                    <SeverityPill severity={h.risk_level} />
                    <span className="text-slate-300">{h.event_count} ({h.attack_count} alerts)</span>
                  </div>
                </td>
                <td className="px-3 py-2.5 text-slate-300">{h.security_status}</td>
                <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatIST(h.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function HostProfilePage({ initialHostKey = '', onSelectHost }) {
  const [hosts, setHosts] = useState([]);
  const [selectedKey, setSelectedKey] = useState(initialHostKey);
  const [profile, setProfile] = useState(null);

  useEffect(() => {
    apiRequest('/api/discovery/hosts')
      .then((res) => {
        const list = res.hosts || [];
        setHosts(list);
        if (!selectedKey && list.length) {
          setSelectedKey(list[0].host_key);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (initialHostKey) setSelectedKey(initialHostKey);
  }, [initialHostKey]);

  useEffect(() => {
    if (!selectedKey) return;
    apiRequest(`/api/discovery/hosts/${encodeURIComponent(selectedKey)}`)
      .then(setProfile)
      .catch(() => setProfile(null));
  }, [selectedKey]);

  const h = profile?.host;

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Cisco FMC-Inspired Host Profile</h2>
          <p className="text-slate-400">Detailed per-host telemetry, connections, events, incidents, applications, and risk posture.</p>
        </div>
        <select
          value={selectedKey}
          onChange={(e) => { setSelectedKey(e.target.value); onSelectHost && onSelectHost(e.target.value); }}
          className="rounded border border-slate-700 bg-[#090f1d] px-3 py-1.5 text-slate-200 max-w-xs"
        >
          {hosts.map((item) => (
            <option key={item.host_key} value={item.host_key}>
              {item.host_key} ({item.event_count} events)
            </option>
          ))}
        </select>
      </div>

      {!h ? (
        <p className="py-10 text-center text-slate-500">Select a discovered host to inspect its profile.</p>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* 1. Host Overview & 7. Risk Level & 8. Vulnerability Info */}
          <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">1. Host Overview & Risk Level</h3>
              <SeverityPill severity={h.risk_level} />
            </div>
            <dl className="grid grid-cols-2 gap-2.5">
              <div><dt className="text-slate-400">Host IP</dt><dd className="font-mono text-sky-300">{h.ip_address}</dd></div>
              <div><dt className="text-slate-400">Hostname</dt><dd className="text-white">{h.hostname}</dd></div>
              <div><dt className="text-slate-400">OS / Device Type</dt><dd className="text-slate-200">{h.os_name} · {h.device_type}</dd></div>
              <div><dt className="text-slate-400">MAC Address</dt><dd className="font-mono text-slate-200">{h.mac_address}</dd></div>
              <div><dt className="text-slate-400">First / Last Seen</dt><dd className="text-slate-300">{formatIST(h.first_seen)} → {formatIST(h.last_seen)}</dd></div>
              <div><dt className="text-slate-400">Open Ports</dt><dd className="font-mono text-slate-200">{h.open_ports?.length ? h.open_ports.join(', ') : 'None Observed'}</dd></div>
            </dl>
            <div className="rounded border border-slate-800 bg-[#090f1d] p-3">
              <p className="font-semibold text-slate-200">8. Vulnerability Information: {profile.vulnerability_status?.status}</p>
              <p className="text-[11px] text-slate-400">{profile.vulnerability_status?.detail}</p>
            </div>
          </div>

          {/* 6. Observed Applications & 5. Related Incidents */}
          <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-3">
            <h3 className="text-sm font-semibold text-white">5. Related Incidents & 6. Observed Applications</h3>
            <div>
              <p className="text-slate-400 mb-1">Observed Process / Applications ({(profile.observed_applications || []).length})</p>
              <div className="flex flex-wrap gap-1.5">
                {(profile.observed_applications || []).length ? profile.observed_applications.map((app) => (
                  <span key={app} className="rounded border border-slate-700 bg-[#090f1d] px-2 py-0.5 font-mono text-slate-200">{app}</span>
                )) : <span className="text-slate-500">Unknown / No host process telemetry</span>}
              </div>
            </div>
            <div>
              <p className="text-slate-400 mb-1">Related Incidents ({(profile.related_incidents || []).length})</p>
              {(profile.related_incidents || []).map((inc) => (
                <div key={inc.id} className="rounded border border-slate-800 bg-[#090f1d] px-3 py-2 mb-1.5 flex justify-between">
                  <span className="text-white font-semibold">{inc.incident_code}: {inc.title}</span>
                  <span className="text-slate-300">{inc.status}</span>
                </div>
              ))}
              {!(profile.related_incidents || []).length && <p className="text-slate-500">No correlated incidents for this host.</p>}
            </div>
          </div>

          {/* 2. Network Connections */}
          <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2">
            <h3 className="text-sm font-semibold text-white">2. Active Network Connections ({(profile.network_connections || []).length})</h3>
            <div className="max-h-56 overflow-y-auto space-y-1">
              {(profile.network_connections || []).map((c, i) => (
                <div key={i} className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-2.5 py-1.5 font-mono text-[11px]">
                  <span className="text-slate-300">{c.protocol} {c.local_addr}:{c.local_port} → {c.remote_addr}:{c.remote_port}</span>
                  <span className="text-sky-300">{c.state} ({c.process_name})</span>
                </div>
              ))}
              {!(profile.network_connections || []).length && <p className="text-slate-500">No active socket connections observed for this host.</p>}
            </div>
          </div>

          {/* 3 & 4. Associated Security Events & Detected Attacks */}
          <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-2">
            <h3 className="text-sm font-semibold text-white">
              3 & 4. Associated Events ({(profile.associated_events || []).length}) · Attacks ({(profile.detected_attacks || []).length})
            </h3>
            <div className="max-h-56 overflow-y-auto space-y-1">
              {(profile.associated_events || []).map((ev) => (
                <div key={ev.id} className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-2.5 py-1.5">
                  <span className="text-slate-200">{ev.attack_type} ({ev.detection_status || ev.action_taken})</span>
                  <span className="text-slate-400">{formatIST(ev.created_at)}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
