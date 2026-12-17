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
    <section id="section-traffic" className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-[#2D1E18]">
            Live Traffic Monitoring ({liveTraffic.total} records)
          </h3>
          <p className="text-xs text-[#6E5045]">
            Real-time host sockets, web requests, and proxy traffic with status classification. Click any entry for details.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {onSourceChange && (
            <div className="inline-flex rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] p-0.5">
              {[
                ['all', 'All Sources'],
                ['events', 'WAF & Proxy Events'],
                ['sockets', 'Live Host Sockets'],
              ].map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => onSourceChange(val)}
                  className={`rounded-lg px-2.5 py-1 font-medium transition ${
                    trafficSource === val ? 'bg-[#DBB06B] text-[#2D1E18] font-semibold' : 'text-[#6E5045] hover:text-[#2D1E18]'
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
                className={`rounded-xl border px-2.5 py-1 font-medium transition ${
                  protocol === proto
                    ? 'border-[#E39A7B] bg-[#E39A7B] text-[#2D1E18] font-semibold'
                    : 'border-[#E6CBB3] bg-[#FAF0E6] text-[#5C4339] hover:bg-[#FFD3AC]/50'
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
                className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-4 text-left transition hover:border-[#E39A7B] hover:bg-[#FFD3AC]/20 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#2D1E18]">
                    {item.protocol} · <span className="uppercase text-[#8B6A5C]">{item.direction || 'outbound'}</span>
                  </span>
                  <TrafficStatusBadge status={item.traffic_status} />
                </div>
                <p className="font-mono text-[11px] text-[#7A3519] break-all">
                  {item.source_ip}:{item.source_port ?? 'N/A'} → {item.destination_ip}:{item.destination_port ?? 'N/A'}
                </p>
                <div className="flex items-center justify-between text-[11px] text-[#6E5045]">
                  <span>{item.packet_count} pkt(s) · {formatBytes(item.traffic_volume_bytes)}</span>
                  <span className="font-medium">{item.firewall_action}</span>
                </div>
                <p className="text-[10px] text-[#967568]">{formatIST(item.timestamp)}</p>
              </button>
            ))}
          </div>
        ) : (
          <p className="py-8 text-center text-xs text-[#967568]">
            No traffic matches the active protocol and filter criteria.
          </p>
        )
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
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
            <tbody className="divide-y divide-[#F1DEC9]">
              {items.map((item) => (
                <tr
                  key={item.id}
                  onClick={() => onSelectEvent(item)}
                  className="cursor-pointer transition hover:bg-[#FFD3AC]/20"
                >
                  <td className="px-3 py-2.5 font-mono text-[#2D1E18]">{item.source_ip}</td>
                  <td className="px-3 py-2.5 font-mono text-[#7A3519]">
                    <span className="block max-w-[200px] truncate" title={item.destination_ip}>
                      {item.destination_ip}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[#6E5045]">{item.source_port ?? 'N/A'}</td>
                  <td className="px-3 py-2.5 font-mono text-[#6E5045]">{item.destination_port ?? 'N/A'}</td>
                  <td className="px-3 py-2.5 font-semibold text-[#2D1E18] whitespace-nowrap">
                    {item.protocol} · <span className="text-[10px] uppercase text-[#8B6A5C]">{item.direction || 'outbound'}</span>
                  </td>
                  <td className="px-3 py-2.5 text-[#5C4339]">{item.packet_count}</td>
                  <td className="px-3 py-2.5 text-[#5C4339]">{formatBytes(item.traffic_volume_bytes)}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-[#8B6A5C]">{formatIST(item.timestamp)}</td>
                  <td className="px-3 py-2.5">
                    <TrafficStatusBadge status={item.traffic_status} />
                  </td>
                </tr>
              ))}
              {!items.length && (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-[#967568]">
                    No traffic matches the active protocol and filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#EED5BE] pt-3 text-xs text-[#6E5045]">
        <span>
          Page {liveTraffic.page} of {liveTraffic.total_pages} ({liveTraffic.total} total)
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={liveTraffic.page <= 1}
            onClick={() => onPageChange(liveTraffic.page - 1)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/60 disabled:opacity-40"
          >
            ← Previous
          </button>
          <button
            type="button"
            disabled={liveTraffic.page >= liveTraffic.total_pages}
            onClick={() => onPageChange(liveTraffic.page + 1)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/60 disabled:opacity-40"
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
    <section id="section-actions" className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-4">
      <div>
        <h3 className="text-base font-semibold text-[#2D1E18]">
          Firewall Actions & Response Monitoring ({actions.length})
        </h3>
        <p className="text-xs text-[#6E5045]">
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
                className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-4 text-left transition hover:border-[#E39A7B] hover:bg-[#FFD3AC]/20 space-y-2"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="font-bold text-[#2D1E18]">{ev.attack_name}</span>
                  <SeverityBadge severity={ev.severity} />
                </div>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-mono text-[#5C4339] truncate max-w-[65%]" title={`${ev.source_ip} -> ${ev.destination_ip}`}>
                    {ev.source_ip} → {ev.destination_ip}
                  </span>
                  <span className="font-semibold text-[#7A1E17]">{ev.firewall_action}</span>
                </div>
                <p className="text-[#2D1E18] font-medium">{ev.action_meaning}</p>
                <p className="text-[11px] text-[#6E5045] line-clamp-2">{ev.detection_reason}</p>
                <p className="text-[10px] text-[#967568]">{formatIST(ev.timestamp)}</p>
              </button>
            ))}
          </div>
        ) : (
          <p className="py-6 text-center text-xs text-[#967568]">
            No firewall response actions recorded in this view yet.
          </p>
        )
      ) : (
        <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045] sticky top-0">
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
            <tbody className="divide-y divide-[#F1DEC9]">
              {actions.map((ev) => (
                <tr
                  key={`act-${ev.id}`}
                  onClick={() => onSelectEvent(ev)}
                  className="cursor-pointer transition hover:bg-[#FFD3AC]/20"
                >
                  <td className="px-3 py-2.5 font-semibold text-[#2D1E18]">{ev.attack_name}</td>
                  <td className="px-3 py-2.5 font-mono text-[#5C4339]">{ev.source_ip}</td>
                  <td className="px-3 py-2.5 font-mono text-[#7A3519]">{ev.destination_ip}</td>
                  <td className="px-3 py-2.5">
                    <SeverityBadge severity={ev.severity} />
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap font-semibold text-[#7A1E17]">{ev.firewall_action}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.timestamp)}</td>
                  <td className="px-3 py-2.5 text-[#5C4339] min-w-[260px]">
                    <p className="font-medium text-[#2D1E18]">{ev.action_meaning}</p>
                    <p className="mt-0.5 text-[11px] text-[#6E5045] truncate max-w-md" title={ev.detection_reason}>
                      {ev.detection_reason}
                    </p>
                  </td>
                </tr>
              ))}
              {!actions.length && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-[#967568]">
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
