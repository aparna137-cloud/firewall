import React, { useEffect, useRef, useState } from 'react';
import { apiRequest } from '../../api/client';
import { formatIST } from '../../utils/time';
import { EnterpriseEventModal, SeverityPill, TimeRangeControls } from '../../components/enterprise/Common';

const ALL_COLUMNS = [
  { key: 'timestamp', label: 'Timestamp (IST)', defaultWidth: 165 },
  { key: 'event_uuid', label: 'Event ID', defaultWidth: 110 },
  { key: 'event_category', label: 'Category', defaultWidth: 145 },
  { key: 'attack_name', label: 'Detection Name', defaultWidth: 160 },
  { key: 'source_ip', label: 'Source IP', defaultWidth: 120 },
  { key: 'source_port', label: 'Src Port', defaultWidth: 75 },
  { key: 'destination_ip', label: 'Destination IP / Host', defaultWidth: 170 },
  { key: 'destination_port', label: 'Dst Port', defaultWidth: 75 },
  { key: 'protocol', label: 'Protocol', defaultWidth: 80 },
  { key: 'application', label: 'App / Service', defaultWidth: 110 },
  { key: 'direction', label: 'Direction', defaultWidth: 85 },
  { key: 'severity', label: 'Severity', defaultWidth: 95 },
  { key: 'confidence', label: 'Confidence', defaultWidth: 90 },
  { key: 'detection_status', label: 'Detection Status', defaultWidth: 150 },
  { key: 'firewall_action', label: 'Firewall Action', defaultWidth: 130 },
  { key: 'matched_rule', label: 'Rule', defaultWidth: 105 },
  { key: 'source_component', label: 'Source Component', defaultWidth: 150 },
  { key: 'organization_name', label: 'Org / Host', defaultWidth: 135 },
];

const DEFAULT_PREFS = {
  visible: ['timestamp', 'event_category', 'attack_name', 'source_ip', 'destination_ip', 'protocol', 'severity', 'detection_status', 'firewall_action', 'source_component'],
  order: ALL_COLUMNS.map((c) => c.key),
  widths: Object.fromEntries(ALL_COLUMNS.map((c) => [c.key, c.defaultWidth])),
};

const EMPTY_FILTERS = {
  search: '',
  sourceIp: '',
  destinationIp: '',
  port: '',
  protocol: 'all',
  severity: 'all',
  eventCategory: 'all',
  detectionStatus: 'all',
  action: 'all',
  attackType: 'all',
  application: '',
  host: '',
  timeRange: 'all',
  startDate: '',
  endDate: '',
  trafficSource: 'all',
  pageSize: '50',
};

export function UnifiedEventsPage({ initialFilters = null, onNavigateHost, onNavigateIncident }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [livePaused, setLivePaused] = useState(false);
  const [newEventsBanner, setNewEventsBanner] = useState(0);
  const lastTotalRef = useRef(null);
  const reqIdRef = useRef(0);

  const mergedInit = { ...EMPTY_FILTERS, ...(initialFilters || {}) };
  const [draft, setDraft] = useState(mergedInit);
  const [applied, setApplied] = useState(mergedInit);
  const [page, setPage] = useState(1);

  const [viewTab, setViewTab] = useState('events'); // 'events' | 'correlated'
  const [expandedGroup, setExpandedGroup] = useState(null);
  const [selectedEvent, setSelectedEvent] = useState(null);

  const [prefs, setPrefs] = useState(DEFAULT_PREFS);
  const [showColConfig, setShowColConfig] = useState(false);
  const [sortCol, setSortCol] = useState('timestamp');
  const [sortDir, setSortDir] = useState('desc');

  const [savedSearches, setSavedSearches] = useState([]);
  const [searchName, setSearchName] = useState('');

  useEffect(() => {
    if (initialFilters) {
      const next = { ...EMPTY_FILTERS, ...initialFilters };
      setDraft(next);
      setApplied(next);
      setPage(1);
    }
  }, [initialFilters]);

  useEffect(() => {
    apiRequest('/api/attack-monitoring/table-prefs?table_key=unified_events')
      .then((res) => {
        if (res?.preferences?.visible) {
          setPrefs({ ...DEFAULT_PREFS, ...res.preferences });
        }
      })
      .catch(() => {});
    apiRequest('/api/attack-monitoring/saved-searches')
      .then((res) => setSavedSearches(res.saved_searches || []))
      .catch(() => {});
  }, []);

  const loadEvents = async (f = applied, pg = page) => {
    const reqId = ++reqIdRef.current;
    const params = new URLSearchParams({
      search: f.search || '',
      source_ip: f.sourceIp || '',
      destination_ip: f.destinationIp || '',
      port: f.port || '',
      protocol: f.protocol || 'all',
      severity: f.severity || 'all',
      event_category: f.eventCategory || 'all',
      detection_status: f.detectionStatus || 'all',
      action: f.action || 'all',
      attack_type: f.attackType || 'all',
      application: f.application || '',
      host: f.host || '',
      time_range: f.timeRange || 'all',
      start_date: f.startDate || '',
      end_date: f.endDate || '',
      source: f.trafficSource || 'all',
      page: String(pg),
      page_size: String(f.pageSize || '50'),
    });
    const res = await apiRequest(`/api/attack-monitoring/overview?${params.toString()}`);
    if (reqId !== reqIdRef.current) return;
    const nextTotal = res?.live_traffic?.total ?? 0;
    if (lastTotalRef.current !== null && nextTotal > lastTotalRef.current) {
      setNewEventsBanner(nextTotal - lastTotalRef.current);
    }
    lastTotalRef.current = nextTotal;
    setData(res);
    setLoading(false);
  };

  useEffect(() => {
    loadEvents(applied, page).catch(() => setLoading(false));
    if (livePaused) return undefined;
    const timer = setInterval(() => {
      loadEvents(applied, page).catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [applied, page, livePaused]);

  const applyFilters = (e) => {
    if (e) e.preventDefault();
    lastTotalRef.current = null;
    setNewEventsBanner(0);
    setApplied({ ...draft });
    setPage(1);
  };

  const resetFilters = () => {
    lastTotalRef.current = null;
    setNewEventsBanner(0);
    setDraft(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
    setPage(1);
  };

  const saveColumnPrefs = async (nextPrefs = prefs) => {
    setPrefs(nextPrefs);
    await apiRequest('/api/attack-monitoring/table-prefs', {
      method: 'PUT',
      body: { table_key: 'unified_events', preferences: nextPrefs },
    }).catch(() => {});
  };

  const toggleColumn = (key) => {
    const visible = prefs.visible.includes(key)
      ? prefs.visible.filter((k) => k !== key)
      : [...prefs.visible, key];
    saveColumnPrefs({ ...prefs, visible });
  };

  const moveColumn = (key, delta) => {
    const idx = prefs.order.indexOf(key);
    const nextIdx = idx + delta;
    if (idx < 0 || nextIdx < 0 || nextIdx >= prefs.order.length) return;
    const order = [...prefs.order];
    [order[idx], order[nextIdx]] = [order[nextIdx], order[idx]];
    saveColumnPrefs({ ...prefs, order });
  };

  const saveCurrentSearch = async () => {
    if (!searchName.trim()) return;
    const res = await apiRequest('/api/attack-monitoring/saved-searches', {
      method: 'POST',
      body: { name: searchName.trim(), filters: draft },
    });
    setSearchName('');
    setSavedSearches((prev) => [res.saved_search, ...prev]);
  };

  const deleteSaved = async (id) => {
    await apiRequest(`/api/attack-monitoring/saved-searches/${id}`, { method: 'DELETE' });
    setSavedSearches((prev) => prev.filter((s) => s.id !== id));
  };

  const rawItems = data?.live_traffic?.items || [];
  const items = [...rawItems].sort((a, b) => {
    const av = a[sortCol] ?? '';
    const bv = b[sortCol] ?? '';
    const cmp = String(av).localeCompare(String(bv), undefined, { numeric: true });
    return sortDir === 'asc' ? cmp : -cmp;
  });

  const activeCols = prefs.order
    .filter((k) => prefs.visible.includes(k))
    .map((k) => ALL_COLUMNS.find((c) => c.key === k))
    .filter(Boolean);

  const renderCell = (ev, colKey) => {
    switch (colKey) {
      case 'timestamp':
        return <span className="whitespace-nowrap text-[#8B6A5C]">{formatIST(ev.timestamp)}</span>;
      case 'event_uuid':
        return <span className="font-mono text-[#8B6A5C]">{String(ev.event_uuid || ev.id).slice(0, 10)}</span>;
      case 'severity':
        return <SeverityPill severity={ev.severity} />;
      case 'confidence':
        return <span className="text-[#5C4339]">{Math.round(Number(ev.confidence || 0.5) * 100)}%</span>;
      case 'firewall_action':
        return <span className="font-semibold text-[#7A1E17] whitespace-nowrap">{ev.firewall_action}</span>;
      case 'attack_name':
        return <span className="font-semibold text-[#2D1E18]">{ev.attack_name}</span>;
      case 'source_ip':
      case 'destination_ip':
        return <span className="font-mono text-[#7A3519]">{ev[colKey]}</span>;
      default:
        return <span className="text-[#5C4339]">{ev[colKey] ?? 'N/A'}</span>;
    }
  };

  return (
    <div className="space-y-4">
      {/* Live View Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Unified Security Event Management</h2>
          <p className="text-xs text-[#6E5045]">
            Centralized WAF, Proxy, URL Filtering, and Host Socket telemetry with correlated incident grouping and customizable table columns.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="inline-flex rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] p-0.5">
            <button
              type="button"
              onClick={() => setViewTab('events')}
              className={`rounded-lg px-2.5 py-1 font-semibold transition ${viewTab === 'events' ? 'bg-[#E39A7B] text-[#2D1E18]' : 'text-[#6E5045] hover:text-[#2D1E18]'}`}
            >
              Event Table ({data?.live_traffic?.total ?? 0})
            </button>
            <button
              type="button"
              onClick={() => setViewTab('correlated')}
              className={`rounded-lg px-2.5 py-1 font-semibold transition ${viewTab === 'correlated' ? 'bg-[#E39A7B] text-[#2D1E18]' : 'text-[#6E5045] hover:text-[#2D1E18]'}`}
            >
              Correlated Groups ({(data?.correlated_groups || []).length})
            </button>
          </div>
          <button
            type="button"
            onClick={() => setLivePaused((p) => !p)}
            className={`rounded-xl border px-3 py-1.5 font-semibold transition ${
              livePaused
                ? 'border-[#E39A7B] bg-[#FFD3AC]/60 text-[#7A3519]'
                : 'border-[#DBB06B] bg-[#DBB06B]/25 text-[#5C3D0E]'
            }`}
          >
            {livePaused ? 'Resume Live' : 'Pause Live'}
          </button>
          <button
            type="button"
            onClick={() => { setNewEventsBanner(0); loadEvents(applied, page); }}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60"
          >
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setShowColConfig((v) => !v)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60"
          >
            Customize Columns
          </button>
        </div>
      </div>

      {newEventsBanner > 0 && (
        <div className="flex items-center justify-between rounded-xl border border-[#DBB06B] bg-[#FFD3AC]/40 px-4 py-2 text-xs text-[#7A3519]">
          <span>{newEventsBanner} new security event(s) detected in Live View.</span>
          <button type="button" onClick={() => setNewEventsBanner(0)} className="font-semibold text-[#9E4F30] hover:underline">Acknowledge</button>
        </div>
      )}

      {/* Column Customizer Drawer */}
      {showColConfig && (
        <div className="rounded-2xl border border-[#E6CBB3] bg-[#FFFDF9] p-4 shadow-sm space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-[#2D1E18]">Show/Hide, Reorder, & Resize Columns (Saved Per User)</h3>
            <button type="button" onClick={() => saveColumnPrefs(DEFAULT_PREFS)} className="font-medium text-[#9E4F30] hover:underline">
              Reset Default Columns
            </button>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {prefs.order.map((key) => {
              const col = ALL_COLUMNS.find((c) => c.key === key);
              if (!col) return null;
              return (
                <div key={key} className="flex items-center justify-between gap-2 rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 px-2.5 py-1.5">
                  <label className="flex items-center gap-2 text-[#2D1E18]">
                    <input type="checkbox" checked={prefs.visible.includes(key)} onChange={() => toggleColumn(key)} className="accent-[#E39A7B]" />
                    <span>{col.label}</span>
                  </label>
                  <div className="flex items-center gap-1">
                    <input
                      type="number"
                      min={60}
                      max={400}
                      value={prefs.widths[key] || col.defaultWidth}
                      onChange={(e) => saveColumnPrefs({ ...prefs, widths: { ...prefs.widths, [key]: Number(e.target.value) || 120 } })}
                      className="w-14 rounded-lg border border-[#E6CBB3] bg-[#FFFDF9] px-1.5 py-0.5 text-[11px] text-[#2D1E18]"
                      title="Column width (px)"
                    />
                    <button type="button" onClick={() => moveColumn(key, -1)} className="rounded-lg border border-[#E6CBB3] bg-[#FFFDF9] px-1.5 text-[#5C4339] hover:bg-[#FFD3AC]/50">←</button>
                    <button type="button" onClick={() => moveColumn(key, 1)} className="rounded-lg border border-[#E6CBB3] bg-[#FFFDF9] px-1.5 text-[#5C4339] hover:bg-[#FFD3AC]/50">→</button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* 12-Filter Form + Saved Searches */}
      <form onSubmit={applyFilters} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-semibold text-[#2D1E18]">Event Filters</h3>
            <TimeRangeControls
              timeRange={draft.timeRange}
              startDate={draft.startDate}
              endDate={draft.endDate}
              onChangeRange={(v) => setDraft((f) => ({ ...f, timeRange: v }))}
              onChangeStart={(v) => setDraft((f) => ({ ...f, startDate: v }))}
              onChangeEnd={(v) => setDraft((f) => ({ ...f, endDate: v }))}
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" className="rounded-xl bg-[#E39A7B] px-3.5 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#d78665]">
              Set Filters
            </button>
            <button type="button" onClick={resetFilters} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#5C4339] hover:bg-[#FFD3AC]/60">
              Reset
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <input value={draft.sourceIp} onChange={(e) => setDraft((f) => ({ ...f, sourceIp: e.target.value }))} placeholder="Source IP..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
          <input value={draft.destinationIp} onChange={(e) => setDraft((f) => ({ ...f, destinationIp: e.target.value }))} placeholder="Destination IP / Domain..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
          <input value={draft.port} onChange={(e) => setDraft((f) => ({ ...f, port: e.target.value }))} placeholder="Port (e.g. 443, 80)..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
          <select value={draft.protocol} onChange={(e) => setDraft((f) => ({ ...f, protocol: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Protocols</option>
            {['IPv4', 'IPv6', 'ICMP', 'TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'SMTP', 'FTP', 'SSH'].map((p) => (
              <option key={p} value={p}>{p}</option>
            ))}
          </select>
          <select value={draft.severity} onChange={(e) => setDraft((f) => ({ ...f, severity: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Severities</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={draft.eventCategory} onChange={(e) => setDraft((f) => ({ ...f, eventCategory: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Event Categories</option>
            {(data?.available_categories || []).map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <select value={draft.detectionStatus} onChange={(e) => setDraft((f) => ({ ...f, detectionStatus: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Detection Statuses</option>
            <option value="suspicious_all">All Suspicious (Suspicious + Potential + Policy Block)</option>
            {['Confirmed Attack', 'Potential Attack', 'Suspicious Activity', 'Blocked Policy Connection', 'Normal Traffic'].map((d) => (
              <option key={d} value={d}>{d}</option>
            ))}
          </select>
          <select value={draft.action} onChange={(e) => setDraft((f) => ({ ...f, action: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Firewall Actions</option>
            <option value="blocked_all">All Stopped (Blocked / Dropped / Refused)</option>
            {['Blocked', 'Dropped', 'Connection Refused', 'Alert Generated', 'Under Investigation', 'Logged', 'Allowed'].map((a) => (
              <option key={a} value={a}>{a}</option>
            ))}
          </select>
          <select value={draft.attackType} onChange={(e) => setDraft((f) => ({ ...f, attackType: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Attack Names</option>
            {(data?.available_attack_types || []).map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <input value={draft.application} onChange={(e) => setDraft((f) => ({ ...f, application: e.target.value }))} placeholder="Application / Process..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
          <input value={draft.host} onChange={(e) => setDraft((f) => ({ ...f, host: e.target.value }))} placeholder="Monitored Host..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
          <select value={draft.pageSize} onChange={(e) => setDraft((f) => ({ ...f, pageSize: e.target.value }))} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="25">25 rows / page</option>
            <option value="50">50 rows / page</option>
            <option value="100">100 rows / page</option>
            <option value="250">250 rows / page</option>
          </select>
        </div>

        {/* Saved Searches Row */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#EED5BE] pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[#8B6A5C]">Saved Searches:</span>
            {savedSearches.map((ss) => (
              <span key={ss.id} className="inline-flex items-center gap-1 rounded-lg border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-0.5">
                <button
                  type="button"
                  onClick={() => {
                    const next = { ...EMPTY_FILTERS, ...(ss.filters || {}) };
                    setDraft(next);
                    setApplied(next);
                    setPage(1);
                  }}
                  className="font-medium text-[#9E4F30] hover:underline"
                >
                  {ss.name}
                </button>
                <button type="button" onClick={() => deleteSaved(ss.id)} className="text-[#8B6A5C] hover:text-[#7A1E17]">×</button>
              </span>
            ))}
            {!savedSearches.length && <span className="text-[#967568]">None saved yet.</span>}
          </div>
          <div className="flex items-center gap-1.5">
            <input
              value={searchName}
              onChange={(e) => setSearchName(e.target.value)}
              placeholder="Save search name..."
              className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none"
            />
            <button type="button" onClick={saveCurrentSearch} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60">
              Save Search
            </button>
          </div>
        </div>
      </form>

      {loading && !data ? (
        <p className="py-10 text-center text-xs text-[#8B6A5C]">Loading Unified Security Events...</p>
      ) : viewTab === 'correlated' ? (
        <div className="space-y-3 text-xs">
          {(data?.correlated_groups || []).map((grp) => {
            const isOpen = expandedGroup === grp.incident_id;
            return (
              <div key={grp.incident_id} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-[#9E4F30]">{grp.incident_code}</span>
                    <span className="font-semibold text-[#2D1E18]">{grp.title}</span>
                    <SeverityPill severity={grp.severity} />
                    <span className="rounded-full border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-0.5 text-[#5C4339]">{grp.status}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setExpandedGroup(isOpen ? null : grp.incident_id)}
                    className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 font-medium text-[#7A3519] hover:bg-[#FFD3AC]/60"
                  >
                    {isOpen ? 'Hide Timeline ▲' : `Expand (${grp.total_related_events} events) ▼`}
                  </button>
                </div>
                <p className="text-[#5C4339]">{grp.correlation_reason}</p>
                <p className="text-[11px] text-[#8B6A5C]">
                  First Seen: {formatIST(grp.first_seen)} · Last Seen: {formatIST(grp.last_seen)} · Affected Hosts: {grp.affected_hosts.join(', ') || 'N/A'}
                </p>
                {isOpen && (
                  <div className="border-t border-[#EED5BE] pt-2 space-y-1.5">
                    {(grp.events || []).map((ev) => (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => setSelectedEvent(ev)}
                        className="flex w-full items-center justify-between rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 px-3 py-1.5 text-left hover:border-[#E39A7B] hover:bg-[#FFD3AC]/30"
                      >
                        <span className="font-mono text-[#2D1E18]">{formatIST(ev.timestamp)} — {ev.attack_name} ({ev.source_ip} → {ev.destination_ip})</span>
                        <span className="text-[#7A1E17] font-semibold">{ev.firewall_action}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
          {!(data?.correlated_groups || []).length && (
            <p className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-8 text-center text-[#967568]">
              No evidence-correlated event groups match the active filters.
            </p>
          )}
        </div>
      ) : (
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] uppercase text-[#6E5045]">
                <tr>
                  {activeCols.map((col) => (
                    <th
                      key={col.key}
                      style={{ minWidth: `${prefs.widths[col.key] || col.defaultWidth}px` }}
                      onClick={() => {
                        setSortDir((d) => (sortCol === col.key ? (d === 'asc' ? 'desc' : 'asc') : 'desc'));
                        setSortCol(col.key);
                      }}
                      className="cursor-pointer px-3 py-2.5 select-none hover:text-[#2D1E18]"
                    >
                      {col.label} {sortCol === col.key ? (sortDir === 'asc' ? '▲' : '▼') : ''}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1DEC9]">
                {items.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="cursor-pointer hover:bg-[#FFD3AC]/20"
                  >
                    {activeCols.map((col) => (
                      <td key={col.key} className="px-3 py-2">{renderCell(ev, col.key)}</td>
                    ))}
                  </tr>
                ))}
                {!items.length && (
                  <tr>
                    <td colSpan={activeCols.length || 1} className="px-4 py-10 text-center text-[#967568]">
                      No security events match your active filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="flex items-center justify-between border-t border-[#EED5BE] bg-[#FAF0E6]/40 px-4 py-2.5 text-xs text-[#6E5045]">
            <span>Page {data?.live_traffic?.page || 1} of {data?.live_traffic?.total_pages || 1} ({data?.live_traffic?.total || 0} total)</span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={(data?.live_traffic?.page || 1) <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/50 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={(data?.live_traffic?.page || 1) >= (data?.live_traffic?.total_pages || 1)}
                onClick={() => setPage((p) => p + 1)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/50 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      <EnterpriseEventModal
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onNavigateHost={onNavigateHost}
        onNavigateIncident={onNavigateIncident}
      />
    </div>
  );
}
