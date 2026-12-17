import React from 'react';

const SEVERITY_STYLES = {
  CRITICAL: {
    badge: 'border-[#E06D60] bg-[#FFB5AB]/45 text-[#7A1E17]',
    dot: 'bg-[#B93829]',
    desc: 'Immediate security concern requiring urgent attention.',
  },
  HIGH: {
    badge: 'border-[#E39A7B] bg-[#FFD3AC]/60 text-[#7A3519]',
    dot: 'bg-[#B4532A]',
    desc: 'Significant suspicious activity requiring investigation.',
  },
  MEDIUM: {
    badge: 'border-[#DBB06B] bg-[#DBB06B]/30 text-[#5C3D0E]',
    dot: 'bg-[#9A6E1C]',
    desc: 'Unusual network activity that needs attention.',
  },
  LOW: {
    badge: 'border-[#E6CBB3] bg-[#FAF0E6] text-[#5C4339]',
    dot: 'bg-[#8B6A5C]',
    desc: 'Minor anomaly or routine policy event to monitor.',
  },
  INFO: {
    badge: 'border-[#EED5BE] bg-[#FFFDF9] text-[#6E5045]',
    dot: 'bg-[#A6897B]',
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
    Normal: 'bg-[#DBB06B]/20 text-[#5C3D0E] border-[#DBB06B]',
    Suspicious: 'bg-[#FFD3AC]/55 text-[#7A3519] border-[#E39A7B]',
    Malicious: 'bg-[#E39A7B]/35 text-[#6D2812] border-[#C96B48]',
    Blocked: 'bg-[#FFB5AB]/45 text-[#7A1E17] border-[#E06D60]',
  };
  return (
    <span className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${styles[status] || styles.Normal}`}>
      {status}
    </span>
  );
}

export function ThreatSeverityLegend() {
  return (
    <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[#2D1E18]">Threat Severity Classification Guide</h3>
        <span className="text-xs text-[#8B6A5C]">Always shown with written labels and color indicators</span>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
        {Object.entries(SEVERITY_STYLES).map(([level, info]) => (
          <div key={level} className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 p-3 space-y-1.5">
            <SeverityBadge severity={level} />
            <p className="text-[#5C4339] leading-relaxed">{info.desc}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
