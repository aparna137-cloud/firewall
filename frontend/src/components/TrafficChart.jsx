import React from 'react';

export function TrafficChart({ data = [], height = 180 }) {
  if (!data.length) {
    return <p className="py-10 text-center text-sm text-[#967568]">No traffic data yet.</p>;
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
              <div className="flex w-full max-w-[36px] flex-col justify-end overflow-hidden rounded-t-lg bg-[#FAF0E6]">
                {blockedH > 0 && (
                  <div
                    className="w-full bg-[#FFB5AB] transition-all"
                    style={{ height: blockedH }}
                    title={`Blocked: ${item.blocked}`}
                  />
                )}
                {allowedH > 0 && (
                  <div
                    className="w-full bg-[#DBB06B] transition-all"
                    style={{ height: allowedH }}
                    title={`Allowed: ${item.allowed}`}
                  />
                )}
              </div>
              <span className="text-[10px] font-medium text-[#8B6A5C]">{item.label}</span>
            </div>
          );
        })}
      </div>
      <div className="mt-4 flex items-center gap-4 text-xs text-[#6E5045]">
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-[#DBB06B]" /> Allowed
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-[#FFB5AB]" /> Blocked / Rate-Limited
        </span>
      </div>
    </div>
  );
}
