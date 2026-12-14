import React from 'react';
import { formatIST } from '../../utils/time';
import { SeverityBadge, TrafficStatusBadge } from './SeverityBadge';

const LIVE_PROTOCOL_FILTERS = ['all', 'TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'SMTP', 'SSH', 'FTP'];

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function LiveTrafficSection({
  liveTraffic = { items: [], total: 0, page: 1, total_pages: 1 },
  protocol,
  trafficSource = 'all',
  viewMode = 'rows',
  onProtocolChange,
  onSourceChange,
  onPageChange,
  onSelectEvent,
}) {
  const items = liveTraffic.items || [];

  return (
    <section id="section-traffic" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-white">
            Live Traffic Monitoring ({liveTraffic.total} records)
          </h3>
          <p className="text-xs text-slate-400">
            Real-time host sockets, web requests, and proxy traffic with status classification. Click any entry for details.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {onSourceChange && (
            <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
              {[
                ['all', 'All Sources'],
                ['events', 'WAF & Proxy Events'],
                ['sockets', 'Live Host Sockets'],
              ].map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => onSourceChange(val)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    trafficSource === val ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          )}
          <div className="flex flex-wrap gap-1.5">
            {LIVE_PROTOCOL_FILTERS.map((proto) => (
              <button
                key={proto}
                type="button"
                onClick={() => onProtocolChange(proto)}
                className={`rounded-lg border px-2.5 py-1 font-medium transition ${
                  protocol === proto
                    ? 'border-indigo-500 bg-indigo-600 text-white'
                    : 'border-slate-800 bg-slate-950 text-slate-300 hover:border-slate-600'
                }`}
              >
                {proto === 'all' ? 'All Protocols' : proto}
              </button>
            ))}
          </div>
        </div>
      </div>

      {viewMode === 'grid' ? (
        items.length > 0 ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 text-xs">
            {items.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectEvent(item)}
                className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-left transition hover:border-indigo-500/50 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white">
                    {item.protocol} · <span className="uppercase text-slate-400">{item.direction || 'outbound'}</span>
                  </span>
                  <TrafficStatusBadge status={item.traffic_status} />
                </div>
                <p className="font-mono text-[11px] text-indigo-300 break-all">
                  {item.source_ip}:{item.source_port ?? 'N/A'} → {item.destination_ip}:{item.destination_port ?? 'N/A'}
                </p>
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>{item.packet_count} pkt(s) · {formatBytes(item.traffic_volume_bytes)}</span>
                  <span>{item.firewall_action}</span>
                </div>
                <p className="text-[10px] text-slate-500">{formatIST(item.timestamp)}</p>
              </button>
            ))}
          </div>
        ) : (
          <p className="py-8 text-center text-xs text-slate-500">
            No traffic matches the active protocol and filter criteria.
          </p>
        )
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Source IP</th>
                <th className="px-3 py-2.5">Destination IP / Host</th>
                <th className="px-3 py-2.5">Src Port</th>
                <th className="px-3 py-2.5">Dst Port</th>
                <th className="px-3 py-2.5">Protocol / Dir</th>
                <th className="px-3 py-2.5">Packets</th>
                <th className="px-3 py-2.5">Volume</th>
                <th className="px-3 py-2.5">Timestamp (IST)</th>
                <th className="px-3 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {items.map((item) => (
                <tr
                  key={item.id}
                  onClick={() => onSelectEvent(item)}
                  className="cursor-pointer transition hover:bg-slate-800/40"
                >
                  <td className="px-3 py-2.5 font-mono text-slate-200">{item.source_ip}</td>
                  <td className="px-3 py-2.5 font-mono text-indigo-300">
                    <span className="block max-w-[200px] truncate" title={item.destination_ip}>
                      {item.destination_ip}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-400">{item.source_port ?? 'N/A'}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-400">{item.destination_port ?? 'N/A'}</td>
                  <td className="px-3 py-2.5 font-semibold text-white whitespace-nowrap">
                    {item.protocol} · <span className="text-[10px] uppercase text-slate-400">{item.direction || 'outbound'}</span>
                  </td>
                  <td className="px-3 py-2.5 text-slate-300">{item.packet_count}</td>
                  <td className="px-3 py-2.5 text-slate-300">{formatBytes(item.traffic_volume_bytes)}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatIST(item.timestamp)}</td>
                  <td className="px-3 py-2.5">
                    <TrafficStatusBadge status={item.traffic_status} />
                  </td>
                </tr>
              ))}
              {!items.length && (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500">
                    No traffic matches the active protocol and filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3 text-xs text-slate-400">
        <span>
          Page {liveTraffic.page} of {liveTraffic.total_pages} ({liveTraffic.total} total)
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={liveTraffic.page <= 1}
            onClick={() => onPageChange(liveTraffic.page - 1)}
            className="rounded-lg border border-slate-700 px-3 py-1 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            ← Previous
          </button>
          <button
            type="button"
            disabled={liveTraffic.page >= liveTraffic.total_pages}
            onClick={() => onPageChange(liveTraffic.page + 1)}
            className="rounded-lg border border-slate-700 px-3 py-1 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            Next →
          </button>
        </div>
      </div>
    </section>
  );
}

export function FirewallActionsSection({ actions = [], viewMode = 'rows', onSelectEvent }) {
  return (
    <section id="section-actions" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
      <div>
        <h3 className="text-base font-semibold text-white">
          Firewall Actions & Response Monitoring ({actions.length})
        </h3>
        <p className="text-xs text-slate-400">
          Shows only verified actions performed by the firewall (Blocking Mode blocks/drops traffic; Monitoring Mode generates alerts and logs).
        </p>
      </div>

      {viewMode === 'grid' ? (
        actions.length > 0 ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 text-xs max-h-[540px] overflow-y-auto pr-1">
            {actions.map((ev) => (
              <button
                key={`act-${ev.id}`}
                type="button"
                onClick={() => onSelectEvent(ev)}
                className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-left transition hover:border-indigo-500/50 space-y-2"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="font-bold text-white">{ev.attack_name}</span>
                  <SeverityBadge severity={ev.severity} />
                </div>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-mono text-slate-300 truncate max-w-[65%]" title={`${ev.source_ip} -> ${ev.destination_ip}`}>
                    {ev.source_ip} → {ev.destination_ip}
                  </span>
                  <span className="font-semibold text-rose-300">{ev.firewall_action}</span>
                </div>
                <p className="text-slate-200 font-medium">{ev.action_meaning}</p>
                <p className="text-[11px] text-slate-400 line-clamp-2">{ev.detection_reason}</p>
                <p className="text-[10px] text-slate-500">{formatIST(ev.timestamp)}</p>
              </button>
            ))}
          </div>
        ) : (
          <p className="py-6 text-center text-xs text-slate-500">
            No firewall response actions recorded in this view yet.
          </p>
        )
      ) : (
        <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/90 uppercase text-slate-400 sticky top-0">
              <tr>
                <th className="px-3 py-2.5">Detected Attack</th>
                <th className="px-3 py-2.5">Source IP</th>
                <th className="px-3 py-2.5">Target</th>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Action Taken</th>
                <th className="px-3 py-2.5">Detection Time (IST)</th>
                <th className="px-3 py-2.5">Reason & Plain Meaning</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {actions.map((ev) => (
                <tr
                  key={`act-${ev.id}`}
                  onClick={() => onSelectEvent(ev)}
                  className="cursor-pointer transition hover:bg-slate-800/40"
                >
                  <td className="px-3 py-2.5 font-semibold text-white">{ev.attack_name}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-300">{ev.source_ip}</td>
                  <td className="px-3 py-2.5 font-mono text-indigo-300">{ev.destination_ip}</td>
                  <td className="px-3 py-2.5">
                    <SeverityBadge severity={ev.severity} />
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap font-semibold text-rose-300">{ev.firewall_action}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatIST(ev.timestamp)}</td>
                  <td className="px-3 py-2.5 text-slate-300 min-w-[260px]">
                    <p className="font-medium text-slate-200">{ev.action_meaning}</p>
                    <p className="mt-0.5 text-[11px] text-slate-400 truncate max-w-md" title={ev.detection_reason}>
                      {ev.detection_reason}
                    </p>
                  </td>
                </tr>
              ))}
              {!actions.length && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No firewall response actions recorded in this view yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
