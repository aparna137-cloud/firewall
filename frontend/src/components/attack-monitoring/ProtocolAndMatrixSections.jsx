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
      ? 'bg-emerald-500/15 text-emerald-300'
      : status.startsWith('Requires')
      ? 'bg-amber-500/15 text-amber-300'
      : 'bg-slate-800 text-slate-300';

  return (
    <section id="section-protocols" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-white">Network Protocol Monitoring</h3>
          <p className="text-xs text-slate-400">
            Tracks Network, Transport, and Application layer protocols with plain-English roles. ICMP and IP operate without TCP/UDP ports.
          </p>
        </div>
        <div className="inline-flex flex-wrap rounded-lg border border-slate-800 bg-slate-950 p-1 text-xs">
          {layers.map((layer) => (
            <button
              key={layer}
              type="button"
              onClick={() => setLayerFilter(layer)}
              className={`rounded-md px-2.5 py-1 transition ${
                layerFilter === layer ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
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
            <div key={p.protocol} className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <span className="text-sm font-bold text-indigo-300">{p.protocol}</span>
                  <span className="ml-2 text-[11px] text-slate-400">{p.layer}</span>
                </div>
                <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${statusBadgeClass(p.status)}`}>
                  {p.status}
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2 rounded-lg bg-slate-900/80 p-2.5 text-[11px]">
                <div>
                  <p className="text-slate-400">Port(s)</p>
                  <p className="font-mono text-slate-200">{p.port_label}</p>
                </div>
                <div>
                  <p className="text-slate-400">Observed</p>
                  <p className="font-semibold text-white">{p.observed_count}</p>
                </div>
                <div>
                  <p className="text-slate-400">Suspicious</p>
                  <p className={p.suspicious_events > 0 ? 'font-bold text-rose-300' : 'text-slate-300'}>
                    {p.suspicious_events} ({formatBytes(p.traffic_volume_bytes)})
                  </p>
                </div>
              </div>
              <p className="text-slate-300 leading-relaxed">{p.simple_explanation}</p>
            </div>
          ))}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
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
            <tbody className="divide-y divide-slate-800">
              {visible.map((p) => (
                <tr key={p.protocol} className="hover:bg-slate-800/30">
                  <td className="px-3 py-2.5 font-bold text-indigo-300">{p.protocol}</td>
                  <td className="px-3 py-2.5 text-slate-300 whitespace-nowrap">{p.layer}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-300 whitespace-nowrap">{p.port_label}</td>
                  <td className="px-3 py-2.5 font-semibold text-white">{p.observed_count}</td>
                  <td className="px-3 py-2.5 text-slate-300">{formatBytes(p.traffic_volume_bytes)}</td>
                  <td className="px-3 py-2.5">
                    <span className={p.suspicious_events > 0 ? 'font-bold text-rose-300' : 'text-slate-400'}>
                      {p.suspicious_events}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${statusBadgeClass(p.status)}`}>
                      {p.status}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 text-slate-300 min-w-[240px]">{p.simple_explanation}</td>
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
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-white">Attack Detection Matrix</h3>
          <p className="text-xs text-slate-400">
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
                      ? 'border-slate-800 bg-slate-950/40 opacity-85 cursor-default'
                      : hasActivity
                      ? 'border-rose-500/40 bg-rose-950/20 hover:border-rose-400 cursor-pointer'
                      : 'border-slate-800 bg-slate-950/60 cursor-default'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-white">{m.attack_type}</span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-indigo-300">
                      {m.protocol}
                    </span>
                  </div>
                  <p className="mt-1.5 text-slate-400">{m.indicator}</p>
                  <p className="mt-2 text-slate-300 leading-relaxed">{m.simple_explanation}</p>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-1 border-t border-slate-800 pt-2 text-[11px]">
                    {!supported ? (
                      <span className="text-amber-300">{m.coverage_note}</span>
                    ) : hasActivity ? (
                      <>
                        <span className="font-semibold text-rose-300">
                          {m.confirmed_count} confirmed · {m.suspicious_count} suspicious/potential
                        </span>
                        <span className="text-indigo-300">Inspect →</span>
                      </>
                    ) : (
                      <span className="text-emerald-300">0 detections (Monitored)</span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 uppercase text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Attack Category</th>
                  <th className="px-3 py-2.5">Protocol</th>
                  <th className="px-3 py-2.5">Detection Indicator</th>
                  <th className="px-3 py-2.5">Simple Explanation</th>
                  <th className="px-3 py-2.5">Coverage / Detections</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {matrix.map((m) => {
                  const supported = m.supported !== false;
                  const hasActivity = supported && m.detected_count > 0;
                  return (
                    <tr
                      key={m.attack_type}
                      onClick={() => m.latest_event && onSelectEvent(m.latest_event)}
                      className={m.latest_event ? 'cursor-pointer hover:bg-slate-800/40' : 'hover:bg-slate-800/20'}
                    >
                      <td className="px-3 py-2.5 font-semibold text-white whitespace-nowrap">{m.attack_type}</td>
                      <td className="px-3 py-2.5 font-mono text-indigo-300 whitespace-nowrap">{m.protocol}</td>
                      <td className="px-3 py-2.5 text-slate-400">{m.indicator}</td>
                      <td className="px-3 py-2.5 text-slate-300 min-w-[230px]">{m.simple_explanation}</td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        {!supported ? (
                          <span className="text-amber-300">{m.coverage_note}</span>
                        ) : hasActivity ? (
                          <span className="font-semibold text-rose-300">
                            {m.confirmed_count} confirmed · {m.suspicious_count} suspicious/potential →
                          </span>
                        ) : (
                          <span className="text-emerald-300">0 detections (Monitored)</span>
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

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-white">
              Detected Attacks & Suspicious Detections ({detectedAttacks.length})
            </h3>
            <p className="text-xs text-slate-400">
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
                  className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-left transition hover:border-indigo-500/50 space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-bold text-white">{ev.attack_name}</span>
                    <SeverityBadge severity={ev.severity} />
                  </div>
                  <div className="font-mono text-[11px] text-slate-300 break-all">
                    {ev.source_ip}:{ev.source_port ?? '*'} → {ev.destination_ip}:{ev.destination_port ?? '*'}
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono text-indigo-300">{ev.protocol} · {ev.direction || 'inbound'} · {ev.packet_count} pkt</span>
                    <span className="font-semibold text-rose-300">{ev.firewall_action}</span>
                  </div>
                  <p className="text-slate-400 line-clamp-2">{ev.non_technical?.what_happened}</p>
                  <div className="flex items-center justify-between border-t border-slate-800 pt-2 text-[10px] text-slate-400">
                    <span>{ev.detection_status}</span>
                    <span>{formatIST(ev.timestamp)}</span>
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <p className="py-6 text-center text-xs text-slate-500">
              No attacks or suspicious events match your active filters.
            </p>
          )
        ) : (
          <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/90 uppercase text-slate-400 sticky top-0">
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
              <tbody className="divide-y divide-slate-800">
                {detectedAttacks.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => onSelectEvent(ev)}
                    className="cursor-pointer transition hover:bg-slate-800/40"
                  >
                    <td className="px-3 py-2.5 font-semibold text-white">{ev.attack_name}</td>
                    <td className="px-3 py-2.5 font-mono text-indigo-300 whitespace-nowrap">
                      {ev.protocol} · <span className="uppercase text-slate-400">{ev.direction || 'inbound'}</span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-300">
                      {ev.source_ip} → {ev.destination_ip}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-400 whitespace-nowrap">
                      {ev.source_port ?? 'N/A'} → {ev.destination_port ?? 'N/A'}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatIST(ev.timestamp)}</td>
                    <td className="px-3 py-2.5 text-slate-200">{ev.packet_count}</td>
                    <td className="px-3 py-2.5">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="px-3 py-2.5 text-slate-300 whitespace-nowrap">{ev.detection_status}</td>
                    <td className="px-3 py-2.5 font-semibold text-rose-300 whitespace-nowrap">{ev.firewall_action}</td>
                    <td className="px-3 py-2.5 text-slate-300 min-w-[230px]">{ev.non_technical?.what_happened}</td>
                  </tr>
                ))}
                {!detectedAttacks.length && (
                  <tr>
                    <td colSpan={10} className="px-4 py-8 text-center text-slate-500">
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
