import React, { useEffect, useState } from 'react';
import { formatIST } from '../../utils/time';

export const SEVERITY_COLORS = {
  CRITICAL: { badge: 'border-rose-600/50 bg-rose-950/60 text-rose-300', bar: '#ef4444', hex: '#ef4444' },
  HIGH: { badge: 'border-orange-600/50 bg-orange-950/60 text-orange-300', bar: '#f97316', hex: '#f97316' },
  MEDIUM: { badge: 'border-amber-600/50 bg-amber-950/60 text-amber-300', bar: '#eab308', hex: '#eab308' },
  LOW: { badge: 'border-emerald-600/50 bg-emerald-950/60 text-emerald-300', bar: '#22c55e', hex: '#22c55e' },
  INFO: { badge: 'border-slate-600 bg-slate-800 text-slate-300', bar: '#64748b', hex: '#64748b' },
};

export function SeverityPill({ severity = 'INFO' }) {
  const key = String(severity || 'INFO').toUpperCase();
  const st = SEVERITY_COLORS[key] || SEVERITY_COLORS.INFO;
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${st.badge}`}>
      {key}
    </span>
  );
}

export function KpiCard({ label, value, subtitle, accent = 'slate', onClick }) {
  const borderMap = {
    rose: 'border-rose-700/50',
    orange: 'border-orange-700/50',
    amber: 'border-amber-700/50',
    emerald: 'border-emerald-700/50',
    sky: 'border-sky-700/50',
    slate: 'border-slate-800',
  };
  const cls = `rounded-lg border ${borderMap[accent] || borderMap.slate} bg-[#0d1526] p-3.5 text-left transition ${
    onClick ? 'cursor-pointer hover:border-sky-500/60 hover:bg-[#111c33]' : ''
  }`;
  const Wrapper = onClick ? 'button' : 'div';
  return (
    <Wrapper type={onClick ? 'button' : undefined} onClick={onClick} className={cls}>
      <p className="text-[11px] font-medium uppercase tracking-wide text-slate-400">{label}</p>
      <p className="mt-1.5 text-2xl font-bold text-slate-100">{value}</p>
      {subtitle && <p className="mt-1 text-[11px] text-slate-400">{subtitle}</p>}
    </Wrapper>
  );
}

export function TimeRangeControls({
  timeRange,
  startDate,
  endDate,
  onChangeRange,
  onChangeStart,
  onChangeEnd,
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <select
        value={timeRange}
        onChange={(e) => onChangeRange(e.target.value)}
        className="rounded-md border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200"
      >
        <option value="all">All Time</option>
        <option value="15m">Last 15 Minutes</option>
        <option value="1h">Last 1 Hour</option>
        <option value="24h">Last 24 Hours</option>
        <option value="7d">Last 7 Days</option>
        <option value="30d">Last 30 Days</option>
        <option value="custom">Custom Date Range</option>
      </select>
      {timeRange === 'custom' && (
        <>
          <input
            type="date"
            value={startDate}
            onChange={(e) => onChangeStart(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#090f1d] px-2 py-1 text-slate-200"
          />
          <span className="text-slate-400">to</span>
          <input
            type="date"
            value={endDate}
            onChange={(e) => onChangeEnd(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#090f1d] px-2 py-1 text-slate-200"
          />
        </>
      )}
    </div>
  );
}

export function ConfirmActionModal({ open, title, message, confirmLabel = 'Confirm Action', danger = true, onConfirm, onCancel }) {
  if (!open) return null;
  return (
    <div onClick={onCancel} className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0d1526] p-5 space-y-4 shadow-xl"
      >
        <h3 className="text-base font-bold text-white">{title}</h3>
        <p className="text-xs text-slate-300 leading-relaxed">{message}</p>
        <div className="flex justify-end gap-2 text-xs">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`rounded-md px-3.5 py-1.5 font-semibold text-white ${
              danger ? 'bg-rose-600 hover:bg-rose-500' : 'bg-sky-600 hover:bg-sky-500'
            }`}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function EnterpriseEventModal({ event, onClose, onNavigateHost, onNavigateIncident }) {
  const [showTechnical, setShowTechnical] = useState(false);

  useEffect(() => {
    setShowTechnical(false);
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
    <div onClick={onClose} className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
      <div
        onClick={(e) => e.stopPropagation()}
        className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-lg border border-slate-700 bg-[#0d1526] p-5 space-y-4 shadow-xl text-xs"
      >
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold text-white">{event.attack_name}</h3>
              <SeverityPill severity={event.severity} />
              <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300">
                {event.detection_status}
              </span>
            </div>
            <p className="text-slate-400">
              {event.event_category || 'Security Event'} · Source: {event.source_component || event.origin_source} · {formatIST(event.timestamp)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800"
          >
            Close
          </button>
        </div>

        {/* Phase 14 Plain-English Administrator Summary */}
        <div className="rounded-lg border border-slate-700/80 bg-[#090f1d] p-4 space-y-3">
          <h4 className="text-sm font-semibold text-sky-300">Plain-English Summary (For Administrators & Management)</h4>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <p className="font-semibold text-slate-200">What happened?</p>
              <p className="mt-0.5 text-slate-300 leading-relaxed">{nt.what_happened}</p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">Why should I care?</p>
              <p className="mt-0.5 text-slate-300 leading-relaxed">{nt.potential_impact}</p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">How serious is it?</p>
              <p className="mt-0.5 text-slate-300 leading-relaxed">
                Severity: <strong>{event.severity}</strong> ({event.detection_status}). Confidence:{' '}
                {Math.round(Number(event.confidence || 0.5) * 100)}%.
              </p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">What did the firewall do?</p>
              <p className="mt-0.5 text-emerald-300 leading-relaxed">{nt.what_firewall_did}</p>
            </div>
          </div>
          <div className="border-t border-slate-800 pt-2.5">
            <p className="font-semibold text-slate-200">What should I do next?</p>
            <p className="mt-0.5 text-slate-300">{nt.admin_recommendation}</p>
          </div>
        </div>

        {/* Expandable Technical Details Panel */}
        <div className="rounded-lg border border-slate-800 bg-[#090f1d]">
          <button
            type="button"
            onClick={() => setShowTechnical((v) => !v)}
            className="flex w-full items-center justify-between px-4 py-2.5 text-left font-semibold text-slate-200 hover:bg-slate-800/40"
          >
            <span>Technical Details (For Cybersecurity Analysts)</span>
            <span className="text-sky-400">{showTechnical ? 'Hide ▲' : 'Expand ▼'}</span>
          </button>
          {showTechnical && (
            <div className="border-t border-slate-800 p-4 space-y-3">
              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div>
                  <dt className="text-slate-400">Event ID</dt>
                  <dd className="font-mono text-slate-200 truncate" title={event.event_uuid || event.id}>{event.event_uuid || event.id}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Source IP : Port</dt>
                  <dd className="font-mono text-slate-200">{event.source_ip}:{event.source_port ?? 'N/A'}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Destination : Port</dt>
                  <dd className="font-mono text-slate-200 truncate" title={event.destination_ip}>
                    {event.destination_ip}:{event.destination_port ?? 'N/A'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Network / Transport / App</dt>
                  <dd className="text-slate-200">
                    {event.network_protocol || 'IPv4'} / {event.transport_protocol || event.protocol} / {event.application_protocol || 'Unknown'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Direction & State</dt>
                  <dd className="uppercase text-slate-200">{event.direction} · {event.connection_state || 'N/A'}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Rule & Enforcement</dt>
                  <dd className="text-slate-200">{event.matched_rule || 'Policy'} · <strong>{event.firewall_action}</strong></dd>
                </div>
              </dl>
              <div>
                <p className="text-slate-400">Evidence / Detection Snippet</p>
                <p className="mt-1 rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300 break-words">
                  {event.detection_reason}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {onNavigateHost && event.source_ip && (
                  <button
                    type="button"
                    onClick={() => { onClose(); onNavigateHost(event.source_ip); }}
                    className="rounded border border-slate-700 px-2.5 py-1 text-sky-300 hover:bg-slate-800"
                  >
                    Open Source Host Profile ({event.source_ip})
                  </button>
                )}
                {onNavigateIncident && event.incident_id && (
                  <button
                    type="button"
                    onClick={() => { onClose(); onNavigateIncident(event.incident_id); }}
                    className="rounded border border-slate-700 px-2.5 py-1 text-amber-300 hover:bg-slate-800"
                  >
                    View Correlated Incident #{event.incident_id}
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function SimpleLineChart({ title, subtitle, data = [], onPointClick }) {
  const maxVal = Math.max(1, ...data.map((d) => d.count || 0));
  const width = 440;
  const height = 140;
  const padX = 20;
  const padY = 16;
  const usableW = width - padX * 2;
  const usableH = height - padY * 2;
  const pts = data.map((d, i) => ({
    x: data.length === 1 ? width / 2 : padX + (i / (data.length - 1)) * usableW,
    y: padY + usableH - ((d.count || 0) / maxVal) * usableH,
    ...d,
  }));

  return (
    <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-semibold text-white">{title}</h4>
        {subtitle && <p className="mt-0.5 text-[11px] text-slate-400">{subtitle}</p>}
      </div>
      {!data.length ? (
        <p className="py-10 text-center text-xs text-slate-500">No data available for this period.</p>
      ) : (
        <div className="mt-3">
          <svg viewBox={`0 0 ${width} ${height}`} className="h-36 w-full">
            <line x1={padX} y1={padY} x2={width - padX} y2={padY} stroke="#1e293b" strokeDasharray="3 3" />
            <line x1={padX} y1={height - padY} x2={width - padX} y2={height - padY} stroke="#334155" />
            {pts.length > 1 && (
              <polyline fill="none" stroke="#38bdf8" strokeWidth="2" points={pts.map((p) => `${p.x},${p.y}`).join(' ')} />
            )}
            {pts.map((p, idx) => (
              <circle
                key={idx}
                cx={p.x}
                cy={p.y}
                r="4"
                fill="#f43f5e"
                className={onPointClick ? 'cursor-pointer' : ''}
                onClick={() => onPointClick && onPointClick(p)}
              >
                <title>{`${p.label}: ${p.count}`}</title>
              </circle>
            ))}
          </svg>
          <div className="mt-1 flex justify-between text-[10px] text-slate-400">
            <span>{data[0]?.label}</span>
            <span>Peak: {maxVal}</span>
            {data.length > 1 && <span>{data[data.length - 1]?.label}</span>}
          </div>
        </div>
      )}
    </div>
  );
}

export function SimpleBarChart({ title, subtitle, items = [], barClass = 'bg-sky-500', onBarClick }) {
  const maxVal = Math.max(1, ...items.map((i) => i.count || 0));
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-semibold text-white">{title}</h4>
        {subtitle && <p className="mt-0.5 text-[11px] text-slate-400">{subtitle}</p>}
      </div>
      {!items.length ? (
        <p className="py-10 text-center text-xs text-slate-500">No data available for this period.</p>
      ) : (
        <div className="mt-3 space-y-2 text-xs">
          {items.map((item) => {
            const label = item.label || item.target;
            const pct = Math.max(4, Math.round(((item.count || 0) / maxVal) * 100));
            return (
              <button
                key={label}
                type="button"
                disabled={!onBarClick}
                onClick={() => onBarClick && onBarClick(label)}
                className={`block w-full text-left space-y-1 ${onBarClick ? 'hover:opacity-90 cursor-pointer' : 'cursor-default'}`}
              >
                <div className="flex justify-between text-slate-300">
                  <span className="truncate pr-2 font-mono">{label}</span>
                  <span className="font-semibold text-white">{item.count}</span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded bg-slate-800">
                  <div className={`h-full rounded ${barClass}`} style={{ width: `${pct}%` }} />
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function SimpleDonutChart({ title, subtitle, slices = [], onSliceClick }) {
  const total = slices.reduce((acc, s) => acc + (s.count || 0), 0);
  const r = 46;
  const circ = 2 * Math.PI * r;
  let cum = 0;
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-4 flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-semibold text-white">{title}</h4>
        {subtitle && <p className="mt-0.5 text-[11px] text-slate-400">{subtitle}</p>}
      </div>
      {total === 0 ? (
        <p className="py-10 text-center text-xs text-slate-500">No data available for this period.</p>
      ) : (
        <div className="my-3 flex flex-wrap items-center justify-center gap-5">
          <div className="relative h-32 w-32 shrink-0">
            <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
              <circle cx="60" cy="60" r={r} fill="none" stroke="#1e293b" strokeWidth="14" />
              {slices.map((s) => {
                if (!s.count) return null;
                const pct = s.count / total;
                const dash = pct * circ;
                const offset = -cum * circ;
                cum += pct;
                return (
                  <circle
                    key={s.label}
                    cx="60"
                    cy="60"
                    r={r}
                    fill="none"
                    stroke={s.color || '#38bdf8'}
                    strokeWidth="14"
                    strokeDasharray={`${dash} ${circ}`}
                    strokeDashoffset={offset}
                  />
                );
              })}
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-lg font-bold text-white">{total}</span>
              <span className="text-[10px] text-slate-400">Total</span>
            </div>
          </div>
          <div className="space-y-1 text-xs min-w-[130px]">
            {slices.map((s) => (
              <button
                key={s.label}
                type="button"
                disabled={!onSliceClick}
                onClick={() => onSliceClick && onSliceClick(s.label)}
                className="flex w-full items-center justify-between gap-3 text-left hover:text-white"
              >
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: s.color || '#38bdf8' }} />
                  {s.label}
                </span>
                <span className="font-semibold text-white">{s.count}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
