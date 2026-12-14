import React from 'react';

const SEVERITY_STYLES = {
  CRITICAL: {
    badge: 'border-rose-500/50 bg-rose-500/20 text-rose-300',
    dot: 'bg-rose-500',
    desc: 'Immediate security concern requiring urgent attention.',
  },
  HIGH: {
    badge: 'border-orange-500/50 bg-orange-500/20 text-orange-300',
    dot: 'bg-orange-500',
    desc: 'Significant suspicious activity requiring investigation.',
  },
  MEDIUM: {
    badge: 'border-amber-500/50 bg-amber-500/20 text-amber-300',
    dot: 'bg-amber-400',
    desc: 'Unusual network activity that needs attention.',
  },
  LOW: {
    badge: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    dot: 'bg-emerald-400',
    desc: 'Minor anomaly or routine policy event to monitor.',
  },
  INFO: {
    badge: 'border-slate-600 bg-slate-800 text-slate-300',
    dot: 'bg-slate-400',
    desc: 'Normal activity or routine informational firewall event.',
  },
};

export function SeverityBadge({ severity = 'LOW' }) {
  const key = String(severity || 'LOW').toUpperCase();
  const style = SEVERITY_STYLES[key] || SEVERITY_STYLES.LOW;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold uppercase ${style.badge}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
      {key}
    </span>
  );
}

export function TrafficStatusBadge({ status = 'Normal' }) {
  const styles = {
    Normal: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    Suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    Malicious: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    Blocked: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  };
  return (
    <span className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${styles[status] || styles.Normal}`}>
      {status}
    </span>
  );
}

export function ThreatSeverityLegend() {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-white">Threat Severity Classification Guide</h3>
        <span className="text-xs text-slate-400">Always shown with written labels and color indicators</span>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
        {Object.entries(SEVERITY_STYLES).map(([level, info]) => (
          <div key={level} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-1.5">
            <SeverityBadge severity={level} />
            <p className="text-slate-300 leading-relaxed">{info.desc}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
