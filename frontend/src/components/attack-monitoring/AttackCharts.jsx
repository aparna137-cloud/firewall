import React from 'react';

function DonutChart({ title, subtitle, slices = [], emptyText = 'No events recorded yet.' }) {
  const total = slices.reduce((acc, s) => acc + (s.count || 0), 0);
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  let cumulative = 0;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-semibold text-white">{title}</h4>
        <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
      </div>

      {total === 0 ? (
        <p className="py-10 text-center text-xs text-slate-500">{emptyText}</p>
      ) : (
        <div className="my-4 flex flex-wrap items-center justify-center gap-6">
          <div className="relative h-36 w-36 shrink-0">
            <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90">
              <circle cx="70" cy="70" r={radius} fill="none" stroke="#1e293b" strokeWidth="18" />
              {slices.map((s) => {
                if (!s.count) return null;
                const pct = s.count / total;
                const dash = pct * circumference;
                const offset = -cumulative * circumference;
                cumulative += pct;
                return (
                  <circle
                    key={s.label}
                    cx="70"
                    cy="70"
                    r={radius}
                    fill="none"
                    stroke={s.color}
                    strokeWidth="18"
                    strokeDasharray={`${dash} ${circumference}`}
                    strokeDashoffset={offset}
                  />
                );
              })}
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
              <span className="text-xl font-bold text-white">{total}</span>
              <span className="text-[10px] uppercase text-slate-400">Total</span>
            </div>
          </div>

          <div className="space-y-1.5 text-xs min-w-[140px]">
            {slices.map((s) => (
              <div key={s.label} className="flex items-center justify-between gap-4">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: s.color }} />
                  {s.label}
                </span>
                <span className="font-semibold text-white">{s.count}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function HorizontalBarChart({ title, subtitle, items = [], barColor = 'bg-indigo-500', emptyText = 'No data available.' }) {
  const maxVal = Math.max(1, ...items.map((i) => i.count || 0));
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-semibold text-white">{title}</h4>
        <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
      </div>
      {!items.length ? (
        <p className="py-10 text-center text-xs text-slate-500">{emptyText}</p>
      ) : (
        <div className="mt-4 space-y-2.5 text-xs">
          {items.map((item) => {
            const label = item.label || item.target;
            const widthPct = Math.max(4, Math.round(((item.count || 0) / maxVal) * 100));
            return (
              <div key={label} className="space-y-1">
                <div className="flex justify-between text-slate-300">
                  <span className="truncate pr-2 font-medium">{label}</span>
                  <span className="font-semibold text-white">{item.count}</span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div className={`h-full rounded-full ${barColor}`} style={{ width: `${widthPct}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function AttacksOverTimeLineChart({ data = [] }) {
  const maxVal = Math.max(1, ...data.map((d) => d.count || 0));
  const width = 460;
  const height = 150;
  const padX = 24;
  const padY = 18;
  const usableW = width - padX * 2;
  const usableH = height - padY * 2;

  const points = data.map((d, idx) => {
    const x = data.length === 1 ? width / 2 : padX + (idx / (data.length - 1)) * usableW;
    const y = padY + usableH - ((d.count || 0) / maxVal) * usableH;
    return { x, y, ...d };
  });

  const polyline = points.map((p) => `${p.x},${p.y}`).join(' ');

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col justify-between">
      <div>
        <h4 className="text-sm font-semibold text-white">Attacks Over Time</h4>
        <p className="mt-0.5 text-xs text-slate-400">
          Shows hourly attack trends so spikes or recurring probes are easy to spot.
        </p>
      </div>
      {!data.length ? (
        <p className="py-10 text-center text-xs text-slate-500">No timed attack events yet.</p>
      ) : (
        <div className="mt-3">
          <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-40">
            <line x1={padX} y1={padY} x2={width - padX} y2={padY} stroke="#1e293b" strokeDasharray="3 3" />
            <line x1={padX} y1={padY + usableH / 2} x2={width - padX} y2={padY + usableH / 2} stroke="#1e293b" strokeDasharray="3 3" />
            <line x1={padX} y1={height - padY} x2={width - padX} y2={height - padY} stroke="#334155" />
            {points.length > 1 && (
              <polyline fill="none" stroke="#6366f1" strokeWidth="2.5" points={polyline} />
            )}
            {points.map((p, idx) => (
              <g key={idx}>
                <circle cx={p.x} cy={p.y} r="4" fill="#fb7185" stroke="#0f172a" strokeWidth="1.5">
                  <title>{`${p.label}: ${p.count} attack(s)`}</title>
                </circle>
              </g>
            ))}
          </svg>
          <div className="mt-1 flex justify-between text-[10px] text-slate-400">
            {data.length === 1 ? (
              <>
                <span>Window: {data[0]?.label}</span>
                <span>{data[0]?.count ?? 0} attack(s)</span>
              </>
            ) : (
              <>
                <span>{data[0]?.label}</span>
                <span>Peak: {maxVal} / hour</span>
                <span>{data[data.length - 1]?.label}</span>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function AttackCharts({ charts = {} }) {
  const severityColors = {
    CRITICAL: '#f43f5e',
    HIGH: '#f97316',
    MEDIUM: '#eab308',
    LOW: '#10b981',
  };
  const severitySlices = (charts.attacks_by_severity || []).map((s) => ({
    ...s,
    color: severityColors[s.label] || '#64748b',
  }));

  const actionColors = {
    'Blocked / Dropped': '#f43f5e',
    Allowed: '#10b981',
    'Alerted / Logged': '#f59e0b',
  };
  const blockedSlices = (charts.blocked_vs_allowed || []).map((s) => ({
    ...s,
    color: actionColors[s.label] || '#6366f1',
  }));

  return (
    <div className="space-y-3">
      <div>
        <h3 className="text-base font-semibold text-white">Visual Security Analytics</h3>
        <p className="text-xs text-slate-400">
          Six synchronized views summarizing severity, timeline, protocols, blocking rate, targets, and top attack types.
        </p>
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <DonutChart
          title="1. Attacks by Severity"
          subtitle="Breaks down detected threats into Critical, High, Medium, and Low urgency."
          slices={severitySlices}
        />
        <AttacksOverTimeLineChart data={charts.attacks_over_time || []} />
        <HorizontalBarChart
          title="3. Attacks by Protocol"
          subtitle="Shows which network or application protocols carried detected threats."
          items={charts.attacks_by_protocol || []}
          barColor="bg-cyan-500"
        />
        <DonutChart
          title="4. Blocked vs Allowed Traffic"
          subtitle="Compares traffic stopped by the firewall against normal allowed traffic."
          slices={blockedSlices}
        />
        <HorizontalBarChart
          title="5. Most Targeted Destinations / IPs"
          subtitle="Highlights which websites, services, or host targets receive the most probes."
          items={charts.top_targeted_ips || []}
          barColor="bg-amber-500"
        />
        <HorizontalBarChart
          title="6. Most Frequently Detected Attack Types"
          subtitle="Ranks the top attack categories identified across your traffic."
          items={charts.top_attack_types || []}
          barColor="bg-rose-500"
        />
      </div>
    </div>
  );
}
