import React from 'react';

export function StatCard({ title, value, subtitle, accent = 'indigo' }) {
  const accentClasses = {
    indigo: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
    emerald: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    rose: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
    amber: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 shadow-sm">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
        <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${accentClasses[accent]}`}>
          Live
        </span>
      </div>
      <p className="mt-3 text-3xl font-bold text-white">{value}</p>
      {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
    </div>
  );
}
