import React, { useEffect, useState } from 'react';
import { formatIST } from '../../utils/time';

export const THEME_PALETTE = {
  peach: '#FFD3AC',
  coral: '#FFB5AB',
  terracotta: '#E39A7B',
  sand: '#DBB06B',
  cream: '#FAF0E6',
  surface: '#FFFDF9',
  charcoal: '#2D1E18',
  umber: '#6E5045',
};

export const SEVERITY_COLORS = {
  CRITICAL: {
    badge: 'border-[#E06D60] bg-[#FFB5AB]/40 text-[#7A1E17]',
    bar: '#FFB5AB',
    hex: '#E06D60',
  },
  HIGH: {
    badge: 'border-[#E39A7B] bg-[#E39A7B]/25 text-[#7A3519]',
    bar: '#E39A7B',
    hex: '#E39A7B',
  },
  MEDIUM: {
    badge: 'border-[#DBB06B] bg-[#DBB06B]/25 text-[#6D4C12]',
    bar: '#DBB06B',
    hex: '#DBB06B',
  },
  LOW: {
    badge: 'border-[#FFD3AC] bg-[#FFD3AC]/45 text-[#6E4523]',
    bar: '#FFD3AC',
    hex: '#FFD3AC',
  },
  INFO: {
    badge: 'border-[#E6CBB3] bg-[#FAF0E6] text-[#6E5045]',
    bar: '#C9B19C',
    hex: '#C9B19C',
  },
};

export function SeverityPill({ severity = 'INFO' }) {
  const key = String(severity || 'INFO').toUpperCase();
  const st = SEVERITY_COLORS[key] || SEVERITY_COLORS.INFO;
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${st.badge}`}>
      {key}
    </span>
  );
}

export function KpiCard({ label, value, subtitle, accent = 'peach', onClick }) {
  const accentMap = {
    rose: 'border-[#FFB5AB] bg-gradient-to-br from-[#FFFDF9] to-[#FFF0ED] hover:border-[#E06D60]',
    coral: 'border-[#FFB5AB] bg-gradient-to-br from-[#FFFDF9] to-[#FFF0ED] hover:border-[#E06D60]',
    orange: 'border-[#E39A7B] bg-gradient-to-br from-[#FFFDF9] to-[#FDF2EC] hover:border-[#C97D5E]',
    terracotta: 'border-[#E39A7B] bg-gradient-to-br from-[#FFFDF9] to-[#FDF2EC] hover:border-[#C97D5E]',
    amber: 'border-[#DBB06B] bg-gradient-to-br from-[#FFFDF9] to-[#FDF6E7] hover:border-[#C4964B]',
    sand: 'border-[#DBB06B] bg-gradient-to-br from-[#FFFDF9] to-[#FDF6E7] hover:border-[#C4964B]',
    emerald: 'border-[#DBB06B] bg-gradient-to-br from-[#FFFDF9] to-[#F9F6EC] hover:border-[#B98D46]',
    sky: 'border-[#FFD3AC] bg-gradient-to-br from-[#FFFDF9] to-[#FFF5EC] hover:border-[#E39A7B]',
    peach: 'border-[#FFD3AC] bg-gradient-to-br from-[#FFFDF9] to-[#FFF5EC] hover:border-[#E39A7B]',
    slate: 'border-[#EED5BE] bg-[#FFFDF9] hover:border-[#E39A7B]',
  };
  const dotMap = {
    rose: 'bg-[#FFB5AB]',
    coral: 'bg-[#FFB5AB]',
    orange: 'bg-[#E39A7B]',
    terracotta: 'bg-[#E39A7B]',
    amber: 'bg-[#DBB06B]',
    sand: 'bg-[#DBB06B]',
    emerald: 'bg-[#DBB06B]',
    sky: 'bg-[#FFD3AC]',
    peach: 'bg-[#FFD3AC]',
    slate: 'bg-[#E6CBB3]',
  };
  const cls = `rounded-2xl border ${accentMap[accent] || accentMap.peach} p-4 text-left shadow-[0_4px_18px_-6px_rgba(120,66,42,0.1)] transition-all duration-200 ${
    onClick ? 'cursor-pointer hover:-translate-y-0.5 hover:shadow-[0_10px_24px_-8px_rgba(166,94,62,0.2)]' : ''
  }`;
  const Wrapper = onClick ? 'button' : 'div';
  return (
    <Wrapper type={onClick ? 'button' : undefined} onClick={onClick} className={cls}>
      <div className="flex items-center justify-between gap-2">
        <p className="text-[11px] font-semibold uppercase tracking-wide text-[#6E5045]">{label}</p>
        <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${dotMap[accent] || dotMap.peach}`} />
      </div>
      <p className="mt-2 text-2xl font-bold text-[#2D1E18]">{value}</p>
      {subtitle && <p className="mt-1 text-[11px] text-[#8B6A5C]">{subtitle}</p>}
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
        className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 font-medium text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:ring-2 focus:ring-[#FFD3AC]/60"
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
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
          />
          <span className="text-[#6E5045]">to</span>
          <input
            type="date"
            value={endDate}
            onChange={(e) => onChangeEnd(e.target.value)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
          />
        </>
      )}
    </div>
  );
}

export function ConfirmActionModal({ open, title, message, confirmLabel = 'Confirm Action', danger = true, onConfirm, onCancel }) {
  if (!open) return null;
  return (
    <div onClick={onCancel} className="fixed inset-0 z-50 flex items-center justify-center bg-[#2D1E18]/45 p-4 backdrop-blur-sm">
      <div
        onClick={(e) => e.stopPropagation()}
        className="animate-fade-slide w-full max-w-md rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-6 space-y-4 shadow-2xl"
      >
        <h3 className="text-base font-bold text-[#2D1E18]">{title}</h3>
        <p className="text-xs text-[#6E5045] leading-relaxed">{message}</p>
        <div className="flex justify-end gap-2 text-xs">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3.5 py-2 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/40 transition"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`rounded-xl px-4 py-2 font-semibold transition ${
              danger
                ? 'bg-[#FFB5AB] text-[#5B1711] hover:bg-[#f79d91]'
                : 'bg-[#E39A7B] text-[#2D1E18] hover:bg-[#d78665]'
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
    <div onClick={onClose} className="fixed inset-0 z-50 flex items-center justify-center bg-[#2D1E18]/45 p-4 backdrop-blur-sm">
      <div
        onClick={(e) => e.stopPropagation()}
        className="animate-fade-slide max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-6 space-y-4 shadow-2xl text-xs"
      >
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#F3DFCE] pb-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold text-[#2D1E18]">{event.attack_name}</h3>
              <SeverityPill severity={event.severity} />
              <span className="rounded-full border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-0.5 text-[11px] font-medium text-[#6E5045]">
                {event.detection_status}
              </span>
            </div>
            <p className="text-[#8B6A5C]">
              {event.event_category || 'Security Event'} · Source: {event.source_component || event.origin_source} · {formatIST(event.timestamp)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/50 transition"
          >
            Close
          </button>
        </div>

        <div className="rounded-2xl border border-[#FFD3AC] bg-[#FFF7EE] p-4 space-y-3">
          <h4 className="text-sm font-bold text-[#7A3519]">Plain-English Summary (For Administrators &amp; Management)</h4>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <p className="font-semibold text-[#2D1E18]">What happened?</p>
              <p className="mt-0.5 text-[#5C4339] leading-relaxed">{nt.what_happened}</p>
            </div>
            <div>
              <p className="font-semibold text-[#2D1E18]">Why should I care?</p>
              <p className="mt-0.5 text-[#5C4339] leading-relaxed">{nt.potential_impact}</p>
            </div>
            <div>
              <p className="font-semibold text-[#2D1E18]">How serious is it?</p>
              <p className="mt-0.5 text-[#5C4339] leading-relaxed">
                Severity: <strong>{event.severity}</strong> ({event.detection_status}). Confidence:{' '}
                {Math.round(Number(event.confidence || 0.5) * 100)}%.
              </p>
            </div>
            <div>
              <p className="font-semibold text-[#2D1E18]">What did the firewall do?</p>
              <p className="mt-0.5 font-medium text-[#6D4C12] leading-relaxed">{nt.what_firewall_did}</p>
            </div>
          </div>
          <div className="border-t border-[#F0D6BE] pt-2.5">
            <p className="font-semibold text-[#2D1E18]">What should I do next?</p>
            <p className="mt-0.5 text-[#5C4339]">{nt.admin_recommendation}</p>
          </div>
        </div>

        <div className="rounded-2xl border border-[#EED5BE] bg-[#FAF0E6]/60">
          <button
            type="button"
            onClick={() => setShowTechnical((v) => !v)}
            className="flex w-full items-center justify-between px-4 py-3 text-left font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/25 transition rounded-2xl"
          >
            <span>Technical Details (For Cybersecurity Analysts)</span>
            <span className="text-[#9E4F30]">{showTechnical ? 'Hide ▲' : 'Expand ▼'}</span>
          </button>
          {showTechnical && (
            <div className="border-t border-[#EED5BE] p-4 space-y-3">
              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div>
                  <dt className="text-[#8B6A5C]">Event ID</dt>
                  <dd className="font-mono text-[#2D1E18] truncate" title={event.event_uuid || event.id}>{event.event_uuid || event.id}</dd>
                </div>
                <div>
                  <dt className="text-[#8B6A5C]">Source IP : Port</dt>
                  <dd className="font-mono text-[#2D1E18]">{event.source_ip}:{event.source_port ?? 'N/A'}</dd>
                </div>
                <div>
                  <dt className="text-[#8B6A5C]">Destination : Port</dt>
                  <dd className="font-mono text-[#2D1E18] truncate" title={event.destination_ip}>
                    {event.destination_ip}:{event.destination_port ?? 'N/A'}
                  </dd>
                </div>
                {event.destination_dns && (
                  <div>
                    <dt className="text-[#8B6A5C]">DNS / Readable Host</dt>
                    <dd className="font-medium text-[#7A3519] break-words">{event.destination_dns}</dd>
                  </div>
                )}
                {event.destination_host_info && (event.destination_host_info.org || event.destination_host_info.tls_cn || event.destination_host_info.country || event.destination_host_info.reputation) && (
                  <div>
                    <dt className="text-[#8B6A5C]">External Host Intel</dt>
                    <dd className="text-[#2D1E18] break-words">
                      {[
                        event.destination_host_info.org || event.destination_host_info.net_name,
                        event.destination_host_info.country,
                        event.destination_host_info.tls_cn ? `TLS: ${event.destination_host_info.tls_cn}` : '',
                        event.destination_host_info.reputation && event.destination_host_info.reputation !== 'Unknown'
                          ? `Rep: ${event.destination_host_info.reputation}`
                          : '',
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </dd>
                  </div>
                )}
                <div>
                  <dt className="text-[#8B6A5C]">Network / Transport / App</dt>
                  <dd className="text-[#2D1E18]">
                    {event.network_protocol || 'IPv4'} / {event.transport_protocol || event.protocol} / {event.application_protocol || 'Unknown'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#8B6A5C]">Direction &amp; State</dt>
                  <dd className="uppercase text-[#2D1E18]">{event.direction} · {event.connection_state || 'N/A'}</dd>
                </div>
                <div>
                  <dt className="text-[#8B6A5C]">Rule &amp; Enforcement</dt>
                  <dd className="text-[#2D1E18]">{event.matched_rule || 'Policy'} · <strong>{event.firewall_action}</strong></dd>
                </div>
              </dl>
              <div>
                <p className="text-[#8B6A5C]">Evidence / Detection Snippet</p>
                <p className="mt-1 rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] p-2.5 font-mono text-[11px] text-[#2D1E18] break-words">
                  {event.detection_reason}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {onNavigateHost && event.source_ip && (
                  <button
                    type="button"
                    onClick={() => { onClose(); onNavigateHost(event.source_ip); }}
                    className="rounded-xl border border-[#E39A7B] bg-[#FFFDF9] px-3 py-1.5 font-medium text-[#7A3519] hover:bg-[#FFD3AC]/40 transition"
                  >
                    Open Source Host Profile ({event.source_ip})
                  </button>
                )}
                {onNavigateIncident && event.incident_id && (
                  <button
                    type="button"
                    onClick={() => { onClose(); onNavigateIncident(event.incident_id); }}
                    className="rounded-xl border border-[#DBB06B] bg-[#FFFDF9] px-3 py-1.5 font-medium text-[#6D4C12] hover:bg-[#DBB06B]/20 transition"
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

  const areaPoints =
    pts.length > 1
      ? `${pts[0].x},${height - padY} ${pts.map((p) => `${p.x},${p.y}`).join(' ')} ${pts[pts.length - 1].x},${height - padY}`
      : '';

  return (
    <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-bold text-[#2D1E18]">{title}</h4>
        {subtitle && <p className="mt-0.5 text-[11px] text-[#8B6A5C]">{subtitle}</p>}
      </div>
      {!data.length ? (
        <p className="py-10 text-center text-xs text-[#967568]">No data available for this period.</p>
      ) : (
        <div className="mt-3">
          <svg viewBox={`0 0 ${width} ${height}`} className="h-36 w-full">
            <line x1={padX} y1={padY} x2={width - padX} y2={padY} stroke="#F3DFCE" strokeDasharray="3 3" />
            <line x1={padX} y1={height - padY} x2={width - padX} y2={height - padY} stroke="#E6CBB3" />
            {areaPoints && <polygon fill="#FFD3AC" fillOpacity="0.45" points={areaPoints} />}
            {pts.length > 1 && (
              <polyline fill="none" stroke="#E39A7B" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" points={pts.map((p) => `${p.x},${p.y}`).join(' ')} />
            )}
            {pts.map((p, idx) => (
              <circle
                key={idx}
                cx={p.x}
                cy={p.y}
                r="4.5"
                fill="#DBB06B"
                stroke="#FFFDF9"
                strokeWidth="1.5"
                className={onPointClick ? 'cursor-pointer' : ''}
                onClick={() => onPointClick && onPointClick(p)}
              >
                <title>{`${p.label}: ${p.count}`}</title>
              </circle>
            ))}
          </svg>
          <div className="mt-1 flex justify-between text-[10px] font-medium text-[#8B6A5C]">
            <span>{data[0]?.label}</span>
            <span>Peak: {maxVal}</span>
            {data.length > 1 && <span>{data[data.length - 1]?.label}</span>}
          </div>
        </div>
      )}
    </div>
  );
}

export function SimpleBarChart({ title, subtitle, items = [], barColorHex, barClass = 'bg-[#E39A7B]', onBarClick }) {
  const maxVal = Math.max(1, ...items.map((i) => i.count || 0));
  const paletteCycle = ['#E39A7B', '#DBB06B', '#FFB5AB', '#FFD3AC'];
  return (
    <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-bold text-[#2D1E18]">{title}</h4>
        {subtitle && <p className="mt-0.5 text-[11px] text-[#8B6A5C]">{subtitle}</p>}
      </div>
      {!items.length ? (
        <p className="py-10 text-center text-xs text-[#967568]">No data available for this period.</p>
      ) : (
        <div className="mt-3 space-y-2.5 text-xs">
          {items.map((item, idx) => {
            const label = item.label || item.target;
            const pct = Math.max(4, Math.round(((item.count || 0) / maxVal) * 100));
            const hex = barColorHex || paletteCycle[idx % paletteCycle.length];
            return (
              <button
                key={label}
                type="button"
                disabled={!onBarClick}
                onClick={() => onBarClick && onBarClick(label)}
                className={`block w-full text-left space-y-1 ${onBarClick ? 'hover:opacity-85 cursor-pointer' : 'cursor-default'}`}
              >
                <div className="flex justify-between text-[#5C4339]">
                  <span className="truncate pr-2 font-mono">{label}</span>
                  <span className="font-bold text-[#2D1E18]">{item.count}</span>
                </div>
                <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#FAF0E6]">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${barColorHex ? '' : barClass}`}
                    style={{ width: `${pct}%`, backgroundColor: hex }}
                  />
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
  const fallbackPalette = ['#FFB5AB', '#E39A7B', '#DBB06B', '#FFD3AC'];
  return (
    <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-bold text-[#2D1E18]">{title}</h4>
        {subtitle && <p className="mt-0.5 text-[11px] text-[#8B6A5C]">{subtitle}</p>}
      </div>
      {total === 0 ? (
        <p className="py-10 text-center text-xs text-[#967568]">No data available for this period.</p>
      ) : (
        <div className="my-3 flex flex-wrap items-center justify-center gap-5">
          <div className="relative h-32 w-32 shrink-0">
            <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
              <circle cx="60" cy="60" r={r} fill="none" stroke="#FAF0E6" strokeWidth="14" />
              {slices.map((s, idx) => {
                if (!s.count) return null;
                const pct = s.count / total;
                const dash = pct * circ;
                const offset = -cum * circ;
                cum += pct;
                const strokeColor = s.color || fallbackPalette[idx % fallbackPalette.length];
                return (
                  <circle
                    key={s.label}
                    cx="60"
                    cy="60"
                    r={r}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth="14"
                    strokeDasharray={`${dash} ${circ}`}
                    strokeDashoffset={offset}
                  />
                );
              })}
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-lg font-bold text-[#2D1E18]">{total}</span>
              <span className="text-[10px] font-medium text-[#8B6A5C]">Total</span>
            </div>
          </div>
          <div className="space-y-1.5 text-xs min-w-[130px]">
            {slices.map((s, idx) => {
              const color = s.color || fallbackPalette[idx % fallbackPalette.length];
              return (
                <button
                  key={s.label}
                  type="button"
                  disabled={!onSliceClick}
                  onClick={() => onSliceClick && onSliceClick(s.label)}
                  className="flex w-full items-center justify-between gap-3 text-left text-[#5C4339] hover:text-[#2D1E18]"
                >
                  <span className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: color }} />
                    {s.label}
                  </span>
                  <span className="font-bold text-[#2D1E18]">{s.count}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
