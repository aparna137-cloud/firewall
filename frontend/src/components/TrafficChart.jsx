import React from 'react';

export function TrafficChart({ data = [], height = 180 }) {
  if (!data.length) {
    return <p className="py-10 text-center text-sm text-slate-500">No traffic data yet.</p>;
  }

  const maxVal = Math.max(1, ...data.map((d) => (d.allowed || 0) + (d.blocked || 0)));

  return (
    <div className="w-full">
      <div className="flex items-end gap-2" style={{ height }}>
        {data.map((item, idx) => {
          const allowedH = Math.round(((item.allowed || 0) / maxVal) * (height - 28));
          const blockedH = Math.round(((item.blocked || 0) / maxVal) * (height - 28));
          return (
            <div key={idx} className="flex flex-1 flex-col items-center justify-end gap-1">
              <div className="flex w-full max-w-[36px] flex-col justify-end overflow-hidden rounded-t-md bg-slate-800/40">
                {blockedH > 0 && (
                  <div
                    className="w-full bg-rose-500/90 transition-all"
                    style={{ height: blockedH }}
                    title={`Blocked: ${item.blocked}`}
                  />
                )}
                {allowedH > 0 && (
                  <div
                    className="w-full bg-emerald-500/85 transition-all"
                    style={{ height: allowedH }}
                    title={`Allowed: ${item.allowed}`}
                  />
                )}
              </div>
              <span className="text-[10px] text-slate-400">{item.label}</span>
            </div>
          );
        })}
      </div>
      <div className="mt-4 flex items-center gap-4 text-xs text-slate-400">
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-emerald-500" /> Allowed
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-rose-500" /> Blocked / Rate-Limited
        </span>
      </div>
    </div>
  );
}
