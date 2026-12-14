import React, { useEffect, useRef, useState } from 'react';
import { apiRequest } from '../api/client';
import { formatIST } from '../utils/time';
import { AttackCharts } from '../components/attack-monitoring/AttackCharts';
import { AttackDetailModal } from '../components/attack-monitoring/AttackDetailModal';
import {
  FirewallActionsSection,
  LiveTrafficSection,
} from '../components/attack-monitoring/LiveTrafficAndActions';
import {
  AttackDetectionMatrixSection,
  ProtocolMonitoringSection,
} from '../components/attack-monitoring/ProtocolAndMatrixSections';
import { ThreatSeverityLegend } from '../components/attack-monitoring/SeverityBadge';

function SummaryCard({ title, value, hint, badgeLabel, accent, icon }) {
  const accentMap = {
    indigo: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
    rose: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
    orange: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
    amber: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    emerald: 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300',
    cyan: 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300',
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-sm flex flex-col justify-between">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
          <span className={`inline-flex h-7 w-7 items-center justify-center rounded-lg border ${accentMap[accent] || accentMap.indigo}`}>
            {icon}
          </span>
          <span>{title}</span>
        </div>
        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${accentMap[accent] || accentMap.indigo}`}>
          {badgeLabel}
        </span>
      </div>
      <p className="mt-3 text-2xl font-bold text-white">{value}</p>
      <p className="mt-1 text-xs text-slate-400 leading-snug">{hint}</p>
    </div>
  );
}

const DEFAULT_FILTERS = {
  search: '',
  protocol: 'all',
  severity: 'all',
  action: 'all',
  attackType: 'all',
  timeRange: 'all',
  trafficSource: 'all',
  pageSize: '50',
};

export function AttacksPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [scanningSystem, setScanningSystem] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [viewMode, setViewMode] = useState('rows'); // 'rows' (Rows & Columns) | 'grid' (Cards Grid)
  const reqIdRef = useRef(0);

  // Draft controls edited in the form; appliedFilters drives the live query when "Set Filters" is clicked
  const [draftFilters, setDraftFilters] = useState(DEFAULT_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(DEFAULT_FILTERS);
  const [page, setPage] = useState(1);

  const load = async (overrideFilters = appliedFilters, overridePage = page) => {
    const reqId = ++reqIdRef.current;
    const params = new URLSearchParams({
      search: (overrideFilters.search || '').trim(),
      protocol: overrideFilters.protocol || 'all',
      severity: overrideFilters.severity || 'all',
      action: overrideFilters.action || 'all',
      attack_type: overrideFilters.attackType || 'all',
      time_range: overrideFilters.timeRange || 'all',
      source: overrideFilters.trafficSource || 'all',
      page: String(overridePage),
      page_size: String(overrideFilters.pageSize || '50'),
    });

    try {
      const res = await apiRequest(`/api/attack-monitoring/overview?${params.toString()}`);
      if (reqId !== reqIdRef.current) return;
      setData(res);
      setError('');
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(err.message || 'Failed to load attack monitoring data.');
    } finally {
      if (reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    load(appliedFilters, page).catch(() => {});
    const timer = setInterval(() => {
      load(appliedFilters, page).catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [appliedFilters, page]);

  const applyFilterPatch = (patch) => {
    const next = { ...draftFilters, ...patch };
    setDraftFilters(next);
    setAppliedFilters(next);
    setPage(1);
  };

  const handleSetFilters = (e) => {
    if (e) e.preventDefault();
    setAppliedFilters({ ...draftFilters });
    setPage(1);
  };

  const hasPendingChanges = Object.keys(DEFAULT_FILTERS).some(
    (k) => draftFilters[k] !== appliedFilters[k],
  );

  const scanWholeSystem = async () => {
    setScanningSystem(true);
    try {
      const res = await apiRequest('/api/system/scan', { method: 'POST', body: {} });
      setScanResult(res);
      await load(appliedFilters, page);
    } catch (err) {
      setError(err.message);
    } finally {
      setScanningSystem(false);
    }
  };

  const resetFilters = () => {
    setDraftFilters(DEFAULT_FILTERS);
    setAppliedFilters(DEFAULT_FILTERS);
    setPage(1);
  };

  const cards = data?.summary_cards || {};
  const panel = data?.plain_english_panel || {};

  const activeTags = [
    appliedFilters.search.trim() && `Search: "${appliedFilters.search.trim()}"`,
    appliedFilters.protocol !== 'all' && `Protocol: ${appliedFilters.protocol}`,
    appliedFilters.severity !== 'all' && `Severity: ${appliedFilters.severity}`,
    appliedFilters.action !== 'all' &&
      `Action: ${appliedFilters.action === 'blocked_all' ? 'All Stopped' : appliedFilters.action}`,
    appliedFilters.attackType !== 'all' && `Attack: ${appliedFilters.attackType}`,
    appliedFilters.timeRange !== 'all' && `Time: ${appliedFilters.timeRange}`,
    appliedFilters.trafficSource !== 'all' && `Source: ${appliedFilters.trafficSource}`,
  ].filter(Boolean);

  return (
    <div className="space-y-6">
      {/* Top Controls & Data Source Separation */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-bold text-white">Attack Monitoring & Threat Analysis</h2>
            <span className="rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-indigo-300">
              Mode: {data?.firewall_mode || 'blocking'}
            </span>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                data?.telemetry_available === false
                  ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                  : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
              }`}
            >
              {data?.telemetry_available === false ? 'WAF & Proxy Telemetry (Host Sockets Restricted)' : 'Live System & WAF Telemetry'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Unified view connecting network protocols, live host/web traffic, attack detections, severity levels, and firewall responses.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('rows')}
              className={`rounded-md px-2.5 py-1.5 font-semibold transition ${
                viewMode === 'rows' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Rows & Columns
            </button>
            <button
              type="button"
              onClick={() => setViewMode('grid')}
              className={`rounded-md px-2.5 py-1.5 font-semibold transition ${
                viewMode === 'grid' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Grid Cards
            </button>
          </div>
          <button
            type="button"
            onClick={scanWholeSystem}
            disabled={scanningSystem}
            className="rounded-lg bg-indigo-600 px-3.5 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-60"
          >
            {scanningSystem ? 'Scanning System...' : 'Scan Whole System'}
          </button>
          <button
            type="button"
            onClick={() => load(appliedFilters, page)}
            className="rounded-lg border border-slate-700 px-3 py-2 text-slate-200 hover:bg-slate-800"
          >
            Refresh
          </button>
        </div>
      </div>

      {/* Quick Section Navigation */}
      <nav className="flex flex-wrap gap-2 text-xs">
        {[
          ['#section-plain-english', 'What Is My Firewall Telling Me?'],
          ['#section-overview', 'Attack Overview'],
          ['#section-protocols', 'Protocols'],
          ['#section-matrix', 'Detection Matrix'],
          ['#section-traffic', 'Live Traffic'],
          ['#section-actions', 'Firewall Actions'],
          ['#section-analytics', 'Charts'],
          ['#section-sites', 'Monitored Sites & Host Targets'],
        ].map(([href, label]) => (
          <a
            key={href}
            href={href}
            className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-slate-300 hover:border-indigo-500/50 hover:text-white"
          >
            {label}
          </a>
        ))}
      </nav>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {scanResult && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-4 py-2.5 text-xs ${
            scanResult.telemetry_available === false
              ? 'border-amber-500/40 bg-amber-950/30 text-amber-200'
              : 'border-emerald-500/40 bg-emerald-950/25 text-emerald-200'
          }`}
        >
          <span>
            {scanResult.telemetry_available === false
              ? 'System socket scan could not read host OS socket tables in this runtime environment. WAF & proxy telemetry remains active.'
              : `System scan completed: ${scanResult.connection_count ?? 0} active connections across ${scanResult.process_count ?? 0} processes · ${(scanResult.findings || []).length} threat finding(s) · ${scanResult.logged_events ?? 0} new alert(s) logged.`}
          </span>
          <button
            type="button"
            onClick={() => setScanResult(null)}
            className="rounded border border-current/30 px-2 py-0.5 text-[11px] hover:bg-white/10"
          >
            Dismiss
          </button>
        </div>
      )}

      {loading && !data ? (
        <p className="py-10 text-center text-sm text-slate-400">Loading Attack Monitoring dashboard...</p>
      ) : (
        <>
          {/* 10. Non-Technical User Explanation Panel */}
          <section
            id="section-plain-english"
            className={`rounded-xl border p-5 space-y-3 ${
              panel.status_level === 'attention'
                ? 'border-rose-500/40 bg-rose-950/20'
                : panel.status_level === 'watch'
                ? 'border-amber-500/40 bg-amber-950/15'
                : 'border-emerald-500/40 bg-emerald-950/15'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-[11px] font-bold uppercase tracking-wider text-indigo-300">
                  What Is My Firewall Telling Me?
                </p>
                <h3 className="mt-0.5 text-base font-bold text-white">{panel.headline}</h3>
                <p className="mt-0.5 text-xs text-slate-300">{panel.summary}</p>
              </div>
              <span
                className={`rounded-full border px-3 py-1 text-xs font-semibold ${
                  panel.admin_attention_needed
                    ? 'border-amber-500/40 bg-amber-500/20 text-amber-200'
                    : 'border-emerald-500/40 bg-emerald-500/20 text-emerald-200'
                }`}
              >
                {panel.admin_attention_needed ? 'Administrator Review Suggested' : 'No Urgent Action Needed'}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 text-xs">
              {(panel.statements || []).map((st, idx) => (
                <div key={idx} className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
                  <p className="font-semibold text-white">{st.text}</p>
                  <p className="mt-1 text-slate-300">{st.detail}</p>
                </div>
              ))}
            </div>
          </section>

          {/* 2. Attack Overview (7 Summary Cards) */}
          <section id="section-overview" className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
              <SummaryCard
                title="Total Attacks"
                value={cards.total_attacks ?? 0}
                hint="All detected attack & policy-violation events"
                badgeLabel="Overview"
                accent="indigo"
                icon={<span className="text-xs font-bold">Σ</span>}
              />
              <SummaryCard
                title="Critical"
                value={cards.critical ?? 0}
                hint="Immediate concern requiring urgent attention"
                badgeLabel="CRITICAL"
                accent="rose"
                icon={<span className="text-xs font-bold">!</span>}
              />
              <SummaryCard
                title="High"
                value={cards.high ?? 0}
                hint="Significant suspicious or hostile activity"
                badgeLabel="HIGH"
                accent="orange"
                icon={<span className="text-xs font-bold">▲</span>}
              />
              <SummaryCard
                title="Medium"
                value={cards.medium ?? 0}
                hint="Unusual network activity worth monitoring"
                badgeLabel="MEDIUM"
                accent="amber"
                icon={<span className="text-xs font-bold">●</span>}
              />
              <SummaryCard
                title="Low"
                value={cards.low ?? 0}
                hint="Minor anomalies tracked for baseline"
                badgeLabel="LOW"
                accent="emerald"
                icon={<span className="text-xs font-bold">✓</span>}
              />
              <SummaryCard
                title="Blocked"
                value={cards.blocked_attacks ?? 0}
                hint="Attacks stopped before reaching targets"
                badgeLabel="Stopped"
                accent="rose"
                icon={<span className="text-xs font-bold">🛡</span>}
              />
              <SummaryCard
                title="Suspicious"
                value={cards.suspicious_events ?? 0}
                hint="Unusual events not yet confirmed attacks"
                badgeLabel="Watch"
                accent="cyan"
                icon={<span className="text-xs font-bold">?</span>}
              />
            </div>

            <ThreatSeverityLegend />
          </section>

          {/* 11. Search & Filtering Controls */}
          <form
            id="section-filters"
            onSubmit={handleSetFilters}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">Search & Filter Security Events</h3>
                <p className="text-[11px] text-slate-400">
                  Choose any filters in the rows and columns below, then click <strong className="text-indigo-300">Set Filters</strong> to update all sections.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="submit"
                  className={`rounded-lg px-3.5 py-1.5 font-semibold text-white transition ${
                    hasPendingChanges
                      ? 'bg-emerald-600 hover:bg-emerald-500 ring-2 ring-emerald-400/50'
                      : 'bg-indigo-600 hover:bg-indigo-500'
                  }`}
                >
                  {hasPendingChanges ? 'Set Filters (Apply Changes)' : 'Set Filters'}
                </button>
                <button
                  type="button"
                  onClick={resetFilters}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800"
                >
                  Reset Filters
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Search IP, Host, or Attack</span>
                <input
                  value={draftFilters.search}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, search: e.target.value }))}
                  placeholder="e.g. 127.0.0.1, SQL, chrome..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                />
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Protocol</span>
                <select
                  value={draftFilters.protocol}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, protocol: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="all">All Protocols</option>
                  {['IP', 'ICMP', 'TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'SMTP', 'FTP', 'SSH'].map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Severity</span>
                <select
                  value={draftFilters.severity}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, severity: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="all">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                  <option value="INFO">INFO</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Firewall Action</span>
                <select
                  value={draftFilters.action}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, action: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="all">All Firewall Actions</option>
                  <option value="blocked_all">All Stopped (Blocked / Dropped / Refused)</option>
                  <option value="Blocked">Blocked (WAF / HTTP Proxy)</option>
                  <option value="Dropped">Dropped (Rate Limiter)</option>
                  <option value="Connection Refused">Connection Refused (HTTPS)</option>
                  <option value="Alert Generated">Alert Generated</option>
                  <option value="Under Investigation">Under Investigation</option>
                  <option value="Logged">Logged</option>
                  <option value="Allowed">Allowed</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Attack Name</span>
                <select
                  value={draftFilters.attackType}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, attackType: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="all">All Attack Names</option>
                  {(data?.available_attack_types || []).map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                  {draftFilters.attackType !== 'all' &&
                    !(data?.available_attack_types || []).includes(draftFilters.attackType) && (
                      <option value={draftFilters.attackType}>{draftFilters.attackType}</option>
                    )}
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Date / Time Window</span>
                <select
                  value={draftFilters.timeRange}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, timeRange: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="all">All Dates / Times</option>
                  <option value="1h">Last 1 Hour</option>
                  <option value="24h">Last 24 Hours</option>
                  <option value="7d">Last 7 Days</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Traffic Source</span>
                <select
                  value={draftFilters.trafficSource}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, trafficSource: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="all">All Sources (WAF + Proxy + Sockets)</option>
                  <option value="events">WAF & Proxy Events Only</option>
                  <option value="sockets">Live Host Sockets Only</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">Rows to Display</span>
                <select
                  value={draftFilters.pageSize}
                  onChange={(e) => setDraftFilters((f) => ({ ...f, pageSize: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200"
                >
                  <option value="15">15 per page</option>
                  <option value="50">50 per page</option>
                  <option value="100">100 per page</option>
                  <option value="250">250 per page</option>
                  <option value="500">500 (Show Max)</option>
                </select>
              </label>
            </div>

            {activeTags.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800 pt-2.5 text-[11px]">
                <span className="text-slate-400">Active Filters:</span>
                {activeTags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-0.5 text-indigo-200"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}
          </form>

          {/* 3. Network Protocol Monitoring */}
          <ProtocolMonitoringSection protocols={data?.protocols || []} viewMode={viewMode} />

          {/* 4. Attack Detection Matrix & Detected Attacks */}
          <AttackDetectionMatrixSection
            matrix={data?.detection_matrix || []}
            detectedAttacks={data?.detected_attacks || []}
            viewMode={viewMode}
            onSelectEvent={setSelectedEvent}
          />

          {/* 5. Live Traffic Monitoring */}
          <LiveTrafficSection
            liveTraffic={data?.live_traffic}
            protocol={appliedFilters.protocol}
            trafficSource={appliedFilters.trafficSource}
            viewMode={viewMode}
            onProtocolChange={(p) => applyFilterPatch({ protocol: p })}
            onSourceChange={(s) => applyFilterPatch({ trafficSource: s })}
            onPageChange={(nextPage) => setPage(nextPage)}
            onSelectEvent={setSelectedEvent}
          />

          {/* 7. Firewall Actions and Response Monitoring */}
          <FirewallActionsSection
            actions={data?.firewall_actions || []}
            viewMode={viewMode}
            onSelectEvent={setSelectedEvent}
          />

          {/* 9. Visual Analytics (6 Charts) */}
          <section id="section-analytics">
            <AttackCharts charts={data?.charts || {}} />
          </section>

          {/* Monitored Sites & Whole-System Targets */}
          <section id="section-sites" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <div>
              <h3 className="text-base font-semibold text-white">
                Monitored Sites & System Targets ({(data?.sites || []).length})
              </h3>
              <p className="text-xs text-slate-400">
                Every website, proxy host, and system process (`system:*`) recorded across the current view. Click any target to filter.
              </p>
            </div>
            {(data?.sites || []).length > 0 ? (
              viewMode === 'grid' ? (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 text-xs max-h-[480px] overflow-y-auto pr-1">
                  {(data?.sites || []).map((site) => (
                    <button
                      key={site.website_domain}
                      type="button"
                      onClick={() => {
                        applyFilterPatch({ search: site.website_domain });
                        document.getElementById('section-filters')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                      }}
                      className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-left transition hover:border-indigo-500/50 space-y-2"
                    >
                      <p className="font-mono font-semibold text-indigo-300 truncate" title={site.website_domain}>
                        {site.website_domain}
                      </p>
                      <div className="grid grid-cols-4 gap-2 rounded-lg bg-slate-900/80 p-2 text-[11px]">
                        <div>
                          <span className="text-slate-400 block">Req</span>
                          <span className="font-semibold text-slate-200">{site.total_requests}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 block">Allowed</span>
                          <span className="font-semibold text-emerald-300">{site.allowed_count}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 block">Blocked</span>
                          <span className="font-semibold text-rose-300">{site.blocked_count}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 block">Watch</span>
                          <span className="font-semibold text-amber-300">{site.suspicious_count}</span>
                        </div>
                      </div>
                      <p className="text-[10px] text-slate-400">Last seen: {formatIST(site.last_seen)}</p>
                    </button>
                  ))}
                </div>
              ) : (
                <div className="overflow-x-auto max-h-[480px] overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-slate-950/90 uppercase text-slate-400 sticky top-0">
                      <tr>
                        <th className="px-3 py-2">Target / Website</th>
                        <th className="px-3 py-2">Requests</th>
                        <th className="px-3 py-2">Allowed</th>
                        <th className="px-3 py-2">Blocked</th>
                        <th className="px-3 py-2">Suspicious</th>
                        <th className="px-3 py-2 text-right">Last Seen (IST)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800">
                      {(data?.sites || []).map((site) => (
                        <tr
                          key={site.website_domain}
                          onClick={() => {
                            applyFilterPatch({ search: site.website_domain });
                            document.getElementById('section-filters')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                          }}
                          className="cursor-pointer hover:bg-slate-800/40"
                        >
                          <td className="px-3 py-2 font-mono font-semibold text-indigo-300">
                            {site.website_domain}
                          </td>
                          <td className="px-3 py-2 text-slate-200">{site.total_requests}</td>
                          <td className="px-3 py-2 font-semibold text-emerald-300">{site.allowed_count}</td>
                          <td className="px-3 py-2 font-semibold text-rose-300">{site.blocked_count}</td>
                          <td className="px-3 py-2 text-amber-300">{site.suspicious_count}</td>
                          <td className="px-3 py-2 text-right whitespace-nowrap text-slate-400">
                            {formatIST(site.last_seen)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : (
              <p className="text-xs text-slate-500">No sites or system targets recorded yet.</p>
            )}
          </section>
        </>
      )}

      {/* 8. Attack Details (Expandable View Modal) */}
      <AttackDetailModal event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
}
