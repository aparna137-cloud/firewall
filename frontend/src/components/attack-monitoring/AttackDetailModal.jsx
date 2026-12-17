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
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#2D1E18]/50 p-4 backdrop-blur-sm"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="max-h-[90vh] w-full max-w-4xl overflow-y-auto rounded-2xl border border-[#E6CBB3] bg-[#FFFDF9] p-6 shadow-2xl space-y-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#EED5BE] pb-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-lg font-bold text-[#2D1E18]">{event.attack_name}</h3>
              <SeverityBadge severity={event.severity} />
              <TrafficStatusBadge status={event.traffic_status} />
            </div>
            <p className="text-xs text-[#8B6A5C]">
              {event.detection_status} · Source: {event.origin_source} · {formatIST(event.timestamp)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-xs font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60"
          >
            Close ✕
          </button>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          {/* Technical Information */}
          <div className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 p-4 space-y-3 text-xs">
            <h4 className="text-sm font-semibold text-[#7A3519]">Technical Information (For Analysts)</h4>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5">
              <div>
                <dt className="text-[#8B6A5C]">Source IP</dt>
                <dd className="font-mono font-semibold text-[#2D1E18]">{event.source_ip}</dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Destination IP / Host</dt>
                <dd className="font-mono font-semibold text-[#2D1E18] truncate" title={event.destination_ip}>
                  {event.destination_ip}
                </dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Source Port</dt>
                <dd className="font-mono text-[#5C4339]">
                  {event.source_port ?? 'N/A'}
                </dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Destination Port</dt>
                <dd className="font-mono text-[#5C4339]">
                  {event.destination_port ?? 'N/A (No Port)'}
                </dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Protocol & Direction</dt>
                <dd className="text-[#5C4339]">
                  {event.protocol} ({event.layer}) · <span className="uppercase">{event.direction || 'inbound'}</span>
                </dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Packets / Volume</dt>
                <dd className="text-[#5C4339]">
                  {event.packet_count} pkt(s) · {formatBytes(event.traffic_volume_bytes)}
                </dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Classification</dt>
                <dd className="text-[#5C4339]">{event.detection_status}</dd>
              </div>
              <div>
                <dt className="text-[#8B6A5C]">Firewall Response</dt>
                <dd className="font-semibold text-[#7A1E17]">{event.firewall_action}</dd>
              </div>
            </dl>
            <div className="border-t border-[#EED5BE] pt-2.5">
              <p className="text-[#8B6A5C]">Detection Evidence</p>
              <p className="mt-1 rounded-lg border border-[#EED5BE] bg-[#FFFDF9] p-2 font-mono text-[11px] text-[#2D1E18] break-words">
                {event.detection_reason}
              </p>
            </div>
          </div>

          {/* Non-Technical Plain-English Explanation */}
          <div className="rounded-xl border border-[#DBB06B] bg-[#FFD3AC]/20 p-4 space-y-3 text-xs">
            <h4 className="text-sm font-semibold text-[#5C3D0E]">Plain-Language Explanation (For Everyone)</h4>
            <div>
              <p className="font-semibold text-[#2D1E18]">What happened?</p>
              <p className="mt-0.5 text-[#5C4339] leading-relaxed">{nt.what_happened}</p>
            </div>
            <div>
              <p className="font-semibold text-[#2D1E18]">Why is it suspicious?</p>
              <p className="mt-0.5 text-[#5C4339] leading-relaxed">{nt.why_suspicious}</p>
            </div>
            <div>
              <p className="font-semibold text-[#2D1E18]">What could happen if it continues?</p>
              <p className="mt-0.5 text-[#5C4339] leading-relaxed">{nt.potential_impact}</p>
            </div>
            <div>
              <p className="font-semibold text-[#2D1E18]">What did the firewall do?</p>
              <p className="mt-0.5 text-[#5C3D0E] font-medium leading-relaxed">{nt.what_firewall_did}</p>
            </div>
            <div className={`rounded-xl border p-2.5 ${nt.admin_action_required ? 'border-[#E06D60] bg-[#FFB5AB]/25' : 'border-[#DBB06B] bg-[#FFFDF9]'}`}>
              <p className="font-semibold text-[#2D1E18]">
                Does the administrator need to take action?{' '}
                <span className={nt.admin_action_required ? 'text-[#7A1E17]' : 'text-[#5C3D0E]'}>
                  {nt.admin_action_required ? 'Yes — Review Recommended' : 'No Immediate Action Needed'}
                </span>
              </p>
              <p className="mt-0.5 text-[#5C4339]">{nt.admin_recommendation}</p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
