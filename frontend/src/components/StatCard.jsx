import React from 'react';

export function StatCard({ title, value, subtitle, accent = 'indigo', onClick, active = false }) {
  const accentClasses = {
    indigo: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
    emerald: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    rose: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
    amber: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  };

  const activeRing = {
    indigo: 'ring-2 ring-indigo-500 border-indigo-500/60',
    emerald: 'ring-2 ring-emerald-500 border-emerald-500/60',
    rose: 'ring-2 ring-rose-500 border-rose-500/60',
    amber: 'ring-2 ring-amber-500 border-amber-500/60',
  };

  const Tag = onClick ? 'button' : 'div';

  return (
    <Tag
      type={onClick ? 'button' : undefined}
      onClick={onClick}
      className={`w-full text-left rounded-xl border bg-slate-900/70 p-5 shadow-sm transition ${
        active ? activeRing[accent] : 'border-slate-800'
      } ${onClick ? 'cursor-pointer hover:border-slate-600 hover:bg-slate-900' : ''}`}
    >
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
        <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${accentClasses[accent]}`}>
          Live
        </span>
      </div>
      <p className="mt-3 text-3xl font-bold text-white">{value}</p>
      <div className="mt-1 flex items-center justify-between gap-2">
        {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
        {onClick && (
          <span className="text-[11px] font-medium text-indigo-400">
            {active ? 'Hide details ▲' : 'View details ▼'}
          </span>
        )}
      </div>
    </Tag>
  );
}
