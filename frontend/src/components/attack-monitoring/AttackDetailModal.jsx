import React, { useEffect } from 'react';
import { formatIST } from '../../utils/time';
import { SeverityBadge, TrafficStatusBadge } from './SeverityBadge';

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function AttackDetailModal({ event, onClose }) {
  useEffect(() => {
    if (!event) return undefined;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [event, onClose]);

  if (!event) return null;
  const nt = event.non_technical || {};

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="max-h-[90vh] w-full max-w-4xl overflow-y-auto rounded-2xl border border-indigo-500/40 bg-slate-900 p-6 shadow-2xl space-y-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-lg font-bold text-white">{event.attack_name}</h3>
              <SeverityBadge severity={event.severity} />
              <TrafficStatusBadge status={event.traffic_status} />
            </div>
            <p className="text-xs text-slate-400">
              {event.detection_status} · Source: {event.origin_source} · {formatIST(event.timestamp)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            Close ✕
          </button>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          {/* Technical Information */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 space-y-3 text-xs">
            <h4 className="text-sm font-semibold text-indigo-300">Technical Information (For Analysts)</h4>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5">
              <div>
                <dt className="text-slate-400">Source IP</dt>
                <dd className="font-mono font-semibold text-white">{event.source_ip}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Destination IP / Host</dt>
                <dd className="font-mono font-semibold text-white truncate" title={event.destination_ip}>
                  {event.destination_ip}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Source Port</dt>
                <dd className="font-mono text-slate-200">
                  {event.source_port ?? 'N/A'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Destination Port</dt>
                <dd className="font-mono text-slate-200">
                  {event.destination_port ?? 'N/A (No Port)'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Protocol & Direction</dt>
                <dd className="text-slate-200">
                  {event.protocol} ({event.layer}) · <span className="uppercase">{event.direction || 'inbound'}</span>
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Packets / Volume</dt>
                <dd className="text-slate-200">
                  {event.packet_count} pkt(s) · {formatBytes(event.traffic_volume_bytes)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Classification</dt>
                <dd className="text-slate-200">{event.detection_status}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Firewall Response</dt>
                <dd className="font-semibold text-rose-300">{event.firewall_action}</dd>
              </div>
            </dl>
            <div className="border-t border-slate-800 pt-2.5">
              <p className="text-slate-400">Detection Evidence</p>
              <p className="mt-1 rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-200 break-words">
                {event.detection_reason}
              </p>
            </div>
          </div>

          {/* Non-Technical Plain-English Explanation */}
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-4 space-y-3 text-xs">
            <h4 className="text-sm font-semibold text-emerald-300">Plain-Language Explanation (For Everyone)</h4>
            <div>
              <p className="font-semibold text-slate-200">What happened?</p>
              <p className="mt-0.5 text-slate-300 leading-relaxed">{nt.what_happened}</p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">Why is it suspicious?</p>
              <p className="mt-0.5 text-slate-300 leading-relaxed">{nt.why_suspicious}</p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">What could happen if it continues?</p>
              <p className="mt-0.5 text-slate-300 leading-relaxed">{nt.potential_impact}</p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">What did the firewall do?</p>
              <p className="mt-0.5 text-emerald-200 leading-relaxed">{nt.what_firewall_did}</p>
            </div>
            <div className={`rounded-lg border p-2.5 ${nt.admin_action_required ? 'border-amber-500/40 bg-amber-950/30' : 'border-slate-800 bg-slate-950/60'}`}>
              <p className="font-semibold text-white">
                Does the administrator need to take action?{' '}
                <span className={nt.admin_action_required ? 'text-amber-300' : 'text-emerald-300'}>
                  {nt.admin_action_required ? 'Yes — Review Recommended' : 'No Immediate Action Needed'}
                </span>
              </p>
              <p className="mt-0.5 text-slate-300">{nt.admin_recommendation}</p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
