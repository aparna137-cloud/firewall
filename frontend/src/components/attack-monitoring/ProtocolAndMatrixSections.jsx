import React, { useState } from 'react';
import { formatIST } from '../../utils/time';
import { SeverityBadge } from './SeverityBadge';

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ProtocolMonitoringSection({ protocols = [], viewMode = 'rows' }) {
  const [layerFilter, setLayerFilter] = useState('all');
  const layers = ['all', 'Network Layer', 'Transport Layer', 'Application Layer'];
  const visible =
    layerFilter === 'all' ? protocols : protocols.filter((p) => p.layer === layerFilter);

  const statusBadgeClass = (status) =>
    status.startsWith('Active')
      ? 'bg-[#DBB06B]/25 text-[#5C3D0E]'
      : status.startsWith('Requires')
      ? 'bg-[#FFD3AC]/60 text-[#7A3519]'
      : 'bg-[#FAF0E6] text-[#6E5045]';

  return (
    <section id="section-protocols" className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-[#2D1E18]">Network Protocol Monitoring</h3>
          <p className="text-xs text-[#6E5045]">
            Tracks Network, Transport, and Application layer protocols with plain-English roles. ICMP and IP operate without TCP/UDP ports.
          </p>
        </div>
        <div className="inline-flex flex-wrap rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] p-1 text-xs">
          {layers.map((layer) => (
            <button
              key={layer}
              type="button"
              onClick={() => setLayerFilter(layer)}
              className={`rounded-lg px-2.5 py-1 transition ${
                layerFilter === layer ? 'bg-[#E39A7B] text-[#2D1E18] font-semibold' : 'text-[#6E5045] hover:text-[#2D1E18]'
              }`}
            >
              {layer === 'all' ? 'All Layers' : layer}
            </button>
          ))}
        </div>
      </div>

      {viewMode === 'grid' ? (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 text-xs">
          {visible.map((p) => (
            <div key={p.protocol} className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <span className="text-sm font-bold text-[#7A3519]">{p.protocol}</span>
                  <span className="ml-2 text-[11px] text-[#8B6A5C]">{p.layer}</span>
                </div>
                <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${statusBadgeClass(p.status)}`}>
                  {p.status}
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2 rounded-lg border border-[#EED5BE] bg-[#FFFDF9] p-2.5 text-[11px]">
                <div>
                  <p className="text-[#8B6A5C]">Port(s)</p>
                  <p className="font-mono text-[#2D1E18]">{p.port_label}</p>
                </div>
                <div>
                  <p className="text-[#8B6A5C]">Observed</p>
                  <p className="font-semibold text-[#2D1E18]">{p.observed_count}</p>
                </div>
                <div>
                  <p className="text-[#8B6A5C]">Suspicious</p>
                  <p className={p.suspicious_events > 0 ? 'font-bold text-[#7A1E17]' : 'text-[#5C4339]'}>
                    {p.suspicious_events} ({formatBytes(p.traffic_volume_bytes)})
                  </p>
                </div>
              </div>
              <p className="text-[#5C4339] leading-relaxed">{p.simple_explanation}</p>
            </div>
          ))}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
              <tr>
                <th className="px-3 py-2.5">Protocol</th>
                <th className="px-3 py-2.5">Layer</th>
                <th className="px-3 py-2.5">Port(s)</th>
                <th className="px-3 py-2.5">Observed</th>
                <th className="px-3 py-2.5">Volume</th>
                <th className="px-3 py-2.5">Suspicious</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">What It Does (Simple)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1DEC9]">
              {visible.map((p) => (
                <tr key={p.protocol} className="hover:bg-[#FFD3AC]/15">
                  <td className="px-3 py-2.5 font-bold text-[#7A3519]">{p.protocol}</td>
                  <td className="px-3 py-2.5 text-[#5C4339] whitespace-nowrap">{p.layer}</td>
                  <td className="px-3 py-2.5 font-mono text-[#5C4339] whitespace-nowrap">{p.port_label}</td>
                  <td className="px-3 py-2.5 font-semibold text-[#2D1E18]">{p.observed_count}</td>
                  <td className="px-3 py-2.5 text-[#5C4339]">{formatBytes(p.traffic_volume_bytes)}</td>
                  <td className="px-3 py-2.5">
                    <span className={p.suspicious_events > 0 ? 'font-bold text-[#7A1E17]' : 'text-[#8B6A5C]'}>
                      {p.suspicious_events}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${statusBadgeClass(p.status)}`}>
                      {p.status}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 text-[#5C4339] min-w-[240px]">{p.simple_explanation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function AttackDetectionMatrixSection({ matrix = [], detectedAttacks = [], viewMode = 'rows', onSelectEvent }) {
  return (
    <section id="section-matrix" className="space-y-5">
      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-4">
        <div>
          <h3 className="text-base font-semibold text-[#2D1E18]">Attack Detection Matrix</h3>
          <p className="text-xs text-[#6E5045]">
            Shows which attack categories are actively monitored versus unsupported without raw packet/auth inspection, and separates Blocked Policy Connections, Suspicious Activity, Potential Attacks, and Confirmed Attacks.
          </p>
        </div>
        {viewMode === 'grid' ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4 text-xs">
            {matrix.map((m) => {
              const supported = m.supported !== false;
              const hasActivity = supported && m.detected_count > 0;
              return (
                <button
                  key={m.attack_type}
                  type="button"
                  disabled={!m.latest_event}
                  onClick={() => m.latest_event && onSelectEvent(m.latest_event)}
                  className={`rounded-xl border p-4 text-left transition ${
                    !supported
                      ? 'border-[#EED5BE] bg-[#FAF0E6]/45 opacity-85 cursor-default'
                      : hasActivity
                      ? 'border-[#E06D60] bg-[#FFB5AB]/20 hover:border-[#C96B48] cursor-pointer'
                      : 'border-[#EED5BE] bg-[#FAF0E6]/70 cursor-default'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-[#2D1E18]">{m.attack_type}</span>
                    <span className="rounded-md border border-[#E6CBB3] bg-[#FFFDF9] px-2 py-0.5 font-mono text-[10px] text-[#7A3519]">
                      {m.protocol}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[#8B6A5C]">{m.indicator}</p>
                  <p className="mt-2 text-[#5C4339] leading-relaxed">{m.simple_explanation}</p>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-1 border-t border-[#EED5BE] pt-2 text-[11px]">
                    {!supported ? (
                      <span className="text-[#7A3519]">{m.coverage_note}</span>
                    ) : hasActivity ? (
                      <>
                        <span className="font-semibold text-[#7A1E17]">
                          {m.confirmed_count} confirmed · {m.suspicious_count} suspicious/potential
                        </span>
                        <span className="text-[#9E4F30] font-semibold">Inspect →</span>
                      </>
                    ) : (
                      <span className="text-[#5C3D0E]">0 detections (Monitored)</span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
                <tr>
                  <th className="px-3 py-2.5">Attack Category</th>
                  <th className="px-3 py-2.5">Protocol</th>
                  <th className="px-3 py-2.5">Detection Indicator</th>
                  <th className="px-3 py-2.5">Simple Explanation</th>
                  <th className="px-3 py-2.5">Coverage / Detections</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1DEC9]">
                {matrix.map((m) => {
                  const supported = m.supported !== false;
                  const hasActivity = supported && m.detected_count > 0;
                  return (
                    <tr
                      key={m.attack_type}
                      onClick={() => m.latest_event && onSelectEvent(m.latest_event)}
                      className={m.latest_event ? 'cursor-pointer hover:bg-[#FFD3AC]/20' : 'hover:bg-[#FAF0E6]/40'}
                    >
                      <td className="px-3 py-2.5 font-semibold text-[#2D1E18] whitespace-nowrap">{m.attack_type}</td>
                      <td className="px-3 py-2.5 font-mono text-[#7A3519] whitespace-nowrap">{m.protocol}</td>
                      <td className="px-3 py-2.5 text-[#6E5045]">{m.indicator}</td>
                      <td className="px-3 py-2.5 text-[#5C4339] min-w-[230px]">{m.simple_explanation}</td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        {!supported ? (
                          <span className="text-[#7A3519]">{m.coverage_note}</span>
                        ) : hasActivity ? (
                          <span className="font-semibold text-[#7A1E17]">
                            {m.confirmed_count} confirmed · {m.suspicious_count} suspicious/potential →
                          </span>
                        ) : (
                          <span className="text-[#5C3D0E]">0 detections (Monitored)</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-[#2D1E18]">
              Detected Attacks & Suspicious Detections ({detectedAttacks.length})
            </h3>
            <p className="text-xs text-[#6E5045]">
              Click any item to open the full technical breakdown and plain-English explanation.
            </p>
          </div>
        </div>
        {viewMode === 'grid' ? (
          detectedAttacks.length > 0 ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 text-xs max-h-[540px] overflow-y-auto pr-1">
              {detectedAttacks.map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => onSelectEvent(ev)}
                  className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 p-4 text-left transition hover:border-[#E39A7B] hover:bg-[#FFD3AC]/20 space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-bold text-[#2D1E18]">{ev.attack_name}</span>
                    <SeverityBadge severity={ev.severity} />
                  </div>
                  <div className="font-mono text-[11px] text-[#5C4339] break-all">
                    {ev.source_ip}:{ev.source_port ?? '*'} → {ev.destination_ip}:{ev.destination_port ?? '*'}
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono text-[#7A3519]">{ev.protocol} · {ev.direction || 'inbound'} · {ev.packet_count} pkt</span>
                    <span className="font-semibold text-[#7A1E17]">{ev.firewall_action}</span>
                  </div>
                  <p className="text-[#6E5045] line-clamp-2">{ev.non_technical?.what_happened}</p>
                  <div className="flex items-center justify-between border-t border-[#EED5BE] pt-2 text-[10px] text-[#8B6A5C]">
                    <span>{ev.detection_status}</span>
                    <span>{formatIST(ev.timestamp)}</span>
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <p className="py-6 text-center text-xs text-[#967568]">
              No attacks or suspicious events match your active filters.
            </p>
          )
        ) : (
          <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045] sticky top-0">
                <tr>
                  <th className="px-3 py-2.5">Attack / Policy Event</th>
                  <th className="px-3 py-2.5">Protocol & Dir</th>
                  <th className="px-3 py-2.5">Source → Destination</th>
                  <th className="px-3 py-2.5">Ports</th>
                  <th className="px-3 py-2.5">Time (IST)</th>
                  <th className="px-3 py-2.5">Packets</th>
                  <th className="px-3 py-2.5">Severity</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Simple Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1DEC9]">
                {detectedAttacks.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => onSelectEvent(ev)}
                    className="cursor-pointer transition hover:bg-[#FFD3AC]/20"
                  >
                    <td className="px-3 py-2.5 font-semibold text-[#2D1E18]">{ev.attack_name}</td>
                    <td className="px-3 py-2.5 font-mono text-[#7A3519] whitespace-nowrap">
                      {ev.protocol} · <span className="uppercase text-[#8B6A5C]">{ev.direction || 'inbound'}</span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[#5C4339]">
                      {ev.source_ip} → {ev.destination_ip}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[#6E5045] whitespace-nowrap">
                      {ev.source_port ?? 'N/A'} → {ev.destination_port ?? 'N/A'}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.timestamp)}</td>
                    <td className="px-3 py-2.5 text-[#2D1E18]">{ev.packet_count}</td>
                    <td className="px-3 py-2.5">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="px-3 py-2.5 text-[#5C4339] whitespace-nowrap">{ev.detection_status}</td>
                    <td className="px-3 py-2.5 font-semibold text-[#7A1E17] whitespace-nowrap">{ev.firewall_action}</td>
                    <td className="px-3 py-2.5 text-[#5C4339] min-w-[230px]">{ev.non_technical?.what_happened}</td>
                  </tr>
                ))}
                {!detectedAttacks.length && (
                  <tr>
                    <td colSpan={10} className="px-4 py-8 text-center text-[#967568]">
                      No attacks or suspicious events match your active filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
