import React from 'react';

export function StatCard({ title, value, subtitle, accent = 'terracotta', onClick, active = false }) {
  const accentClasses = {
    indigo: 'border-[#FFD3AC] bg-[#FFD3AC]/35 text-[#6E4523]',
    terracotta: 'border-[#E39A7B] bg-[#E39A7B]/20 text-[#7A3519]',
    emerald: 'border-[#DBB06B] bg-[#DBB06B]/25 text-[#6D4C12]',
    rose: 'border-[#FFB5AB] bg-[#FFB5AB]/35 text-[#7A1E17]',
    amber: 'border-[#DBB06B] bg-[#FFD3AC]/40 text-[#6D4C12]',
  };

  const activeRing = {
    indigo: 'ring-2 ring-[#E39A7B] border-[#E39A7B]',
    terracotta: 'ring-2 ring-[#E39A7B] border-[#E39A7B]',
    emerald: 'ring-2 ring-[#DBB06B] border-[#DBB06B]',
    rose: 'ring-2 ring-[#FFB5AB] border-[#E06D60]',
    amber: 'ring-2 ring-[#DBB06B] border-[#DBB06B]',
  };

  const Tag = onClick ? 'button' : 'div';

  return (
    <Tag
      type={onClick ? 'button' : undefined}
      onClick={onClick}
      className={`w-full text-left rounded-2xl border bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] transition-all ${
        active ? activeRing[accent] || activeRing.terracotta : 'border-[#EED5BE]'
      } ${onClick ? 'cursor-pointer hover:-translate-y-0.5 hover:border-[#E39A7B]' : ''}`}
    >
      <div className="flex items-center justify-between">
        <p className="text-xs font-semibold uppercase tracking-wider text-[#6E5045]">{title}</p>
        <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${accentClasses[accent] || accentClasses.terracotta}`}>
          Live
        </span>
      </div>
      <p className="mt-3 text-3xl font-bold text-[#2D1E18]">{value}</p>
      <div className="mt-1 flex items-center justify-between gap-2">
        {subtitle && <p className="text-xs text-[#8B6A5C]">{subtitle}</p>}
        {onClick && (
          <span className="text-[11px] font-semibold text-[#9E4F30]">
            {active ? 'Hide details ▲' : 'View details ▼'}
          </span>
        )}
      </div>
    </Tag>
  );
}
