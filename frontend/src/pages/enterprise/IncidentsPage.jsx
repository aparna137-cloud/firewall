import React, { useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { formatIST } from '../../utils/time';
import { SeverityPill } from '../../components/enterprise/Common';

const STATUSES = ['New', 'Under Investigation', 'Escalated', 'Contained', 'Resolved', 'Closed', 'False Positive'];

export function IncidentsPage({ initialIncidentId = null }) {
  const { user } = useAuth();
  const perms = user?.permissions || [];
  const isAdminRole = ['admin', 'super_admin'].includes(user?.role);
  const canInvestigate = isAdminRole || perms.includes('investigate_incidents');
  const canManage = isAdminRole || perms.includes('manage_incidents');

  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(initialIncidentId);
  const [detail, setDetail] = useState(null);
  const [statusFilter, setStatusFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [windowMins, setWindowMins] = useState('30');
  const [noteText, setNoteText] = useState('');
  const [assignee, setAssignee] = useState('');
  const [fpReason, setFpReason] = useState('');
  const [fpModalOpen, setFpModalOpen] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const loadList = async () => {
    const res = await apiRequest(`/api/incidents?status=${encodeURIComponent(statusFilter)}&search=${encodeURIComponent(search)}`);
    const list = res.incidents || [];
    setIncidents(list);
    if (!selectedId && list.length) {
      setSelectedId(list[0].id);
    }
  };

  const loadDetail = async (id) => {
    if (!id) return;
    const res = await apiRequest(`/api/incidents/${id}`);
    setDetail(res);
    setAssignee(res.incident?.assigned_to || '');
  };

  useEffect(() => {
    loadList().catch((e) => setErr(e.message));
  }, [statusFilter, search]);

  useEffect(() => {
    if (initialIncidentId) setSelectedId(initialIncidentId);
  }, [initialIncidentId]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId).catch(() => {});
  }, [selectedId]);

  const runCorrelation = async () => {
    setErr('');
    const res = await apiRequest('/api/incidents/correlate', {
      method: 'POST',
      body: { window_minutes: Number(windowMins) || 30 },
    });
    setMsg(`Correlation complete (${windowMins}m window): ${res.created_incidents} new incident(s), ${res.linked_events} linked event(s).`);
    await loadList();
  };

  const updateIncident = async (patch) => {
    setErr('');
    setMsg('');
    try {
      await apiRequest(`/api/incidents/${selectedId}`, { method: 'PATCH', body: patch });
      setMsg('Incident updated and audit log recorded.');
      await loadList();
      await loadDetail(selectedId);
    } catch (e) {
      setErr(e.message);
    }
  };

  const addNote = async (e) => {
    e.preventDefault();
    if (!noteText.trim()) return;
    await apiRequest(`/api/incidents/${selectedId}/notes`, {
      method: 'POST',
      body: { content: noteText.trim() },
    });
    setNoteText('');
    await loadDetail(selectedId);
  };

  const inc = detail?.incident;
  const pe = inc?.plain_english || {};

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0d1526] p-4">
        <div>
          <h2 className="text-base font-bold text-white">Incident Management & Event Correlation</h2>
          <p className="text-slate-400">
            Groups related threats using evidence-based target and multi-stage correlation windows (unrelated connections stay separate).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search incident / IP..." className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200" />
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="rounded border border-slate-700 bg-[#090f1d] px-2.5 py-1.5 text-slate-200">
            <option value="all">All Statuses</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          {canInvestigate && (
            <>
              <select value={windowMins} onChange={(e) => setWindowMins(e.target.value)} className="rounded border border-slate-700 bg-[#090f1d] px-2 py-1.5 text-slate-200">
                <option value="15">15m Window</option>
                <option value="30">30m Window</option>
                <option value="60">60m Window</option>
                <option value="180">3h Window</option>
              </select>
              <button type="button" onClick={runCorrelation} className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500">
                Run Correlation
              </button>
            </>
          )}
        </div>
      </div>

      {msg && <p className="rounded border border-emerald-700/60 bg-emerald-950/40 px-3 py-2 text-emerald-300">{msg}</p>}
      {err && <p className="rounded border border-rose-700/60 bg-rose-950/40 px-3 py-2 text-rose-300">{err}</p>}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Left Incident List */}
        <div className="rounded-lg border border-slate-800 bg-[#0d1526] p-3 space-y-2 max-h-[680px] overflow-y-auto">
          {incidents.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setSelectedId(item.id)}
              className={`w-full rounded border p-3 text-left transition space-y-1.5 ${
                selectedId === item.id ? 'border-sky-500 bg-[#111c33]' : 'border-slate-800 bg-[#090f1d] hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-bold text-sky-300">{item.incident_code}</span>
                <SeverityPill severity={item.severity} />
              </div>
              <p className="font-semibold text-white">{item.title}</p>
              <div className="flex justify-between text-[11px] text-slate-400">
                <span>{item.status}</span>
                <span>{item.event_count} events · {formatIST(item.last_seen)}</span>
              </div>
            </button>
          ))}
          {!incidents.length && <p className="py-8 text-center text-slate-500">No correlated incidents found.</p>}
        </div>

        {/* Right Investigation Detail */}
        <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#0d1526] p-4 space-y-4">
          {!inc ? (
            <p className="py-12 text-center text-slate-500">Select an incident to inspect timeline, evidence, and response actions.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-bold text-sky-300">{inc.incident_code}</span>
                    <SeverityPill severity={inc.severity} />
                    <span className="rounded border border-slate-700 px-2 py-0.5 text-slate-200">{inc.status}</span>
                    <span className="text-slate-400">Confidence: {Math.round(Number(inc.confidence || 0.5) * 100)}%</span>
                  </div>
                  <h3 className="mt-1 text-base font-bold text-white">{inc.title}</h3>
                </div>
                {canInvestigate && (
                  <div className="flex flex-wrap gap-1.5">
                    {['Under Investigation', 'Escalated'].map((st) => (
                      <button key={st} type="button" onClick={() => updateIncident({ status: st })} className="rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800">
                        {st}
                      </button>
                    ))}
                    {canManage && ['Contained', 'Resolved', 'Closed'].map((st) => (
                      <button key={st} type="button" onClick={() => updateIncident({ status: st })} className="rounded border border-emerald-700/60 px-2.5 py-1 text-emerald-300 hover:bg-emerald-950/40">
                        {st}
                      </button>
                    ))}
                    {canManage && (
                      <button type="button" onClick={() => setFpModalOpen(true)} className="rounded border border-amber-700/60 px-2.5 py-1 text-amber-300 hover:bg-amber-950/40">
                        Mark False Positive
                      </button>
                    )}
                  </div>
                )}
              </div>

              {/* Plain-English 5-Question Summary */}
              <div className="rounded border border-slate-800 bg-[#090f1d] p-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div><p className="font-semibold text-sky-300">What happened?</p><p className="text-slate-300">{pe.what_happened}</p></div>
                <div><p className="font-semibold text-sky-300">Which system was affected?</p><p className="text-slate-300">{pe.which_system_affected}</p></div>
                <div><p className="font-semibold text-sky-300">Why was it detected?</p><p className="text-slate-300">{pe.why_detected}</p></div>
                <div><p className="font-semibold text-sky-300">What did the firewall do?</p><p className="text-emerald-300">{pe.what_firewall_did}</p></div>
                <div className="sm:col-span-2"><p className="font-semibold text-sky-300">What should the administrator do next?</p><p className="text-slate-300">{pe.what_admin_should_do}</p></div>
              </div>

              {/* Assignment & False Positive Banner */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#090f1d] p-3">
                <div className="text-slate-300">
                  First Seen: <strong>{formatIST(inc.first_seen)}</strong> · Last Seen: <strong>{formatIST(inc.last_seen)}</strong> · Events: <strong>{inc.event_count}</strong>
                </div>
                {canManage && (
                  <div className="flex items-center gap-1.5">
                    <input value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Assign admin email..." className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-200" />
                    <button type="button" onClick={() => updateIncident({ assigned_to: assignee })} className="rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800">Assign</button>
                  </div>
                )}
              </div>

              {inc.false_positive_reason && (
                <div className="rounded border border-amber-700/50 bg-amber-950/30 px-3 py-2 text-amber-200">
                  Marked False Positive: {inc.false_positive_reason}
                </div>
              )}

              {/* Related Events Timeline */}
              <div className="space-y-1.5">
                <h4 className="font-semibold text-white">Correlated Event Timeline ({(detail?.related_events || []).length})</h4>
                <div className="max-h-44 overflow-y-auto space-y-1">
                  {(detail?.related_events || []).map((ev) => (
                    <div key={ev.id} className="flex justify-between rounded border border-slate-800 bg-[#090f1d] px-3 py-1.5">
                      <span className="font-mono text-slate-300">{formatIST(ev.created_at)} — {ev.attack_type} ({ev.source_ip} → {ev.destination_ip})</span>
                      <span className="text-rose-300 font-semibold">{ev.enforcement_status || ev.action_taken}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Notes */}
              <div className="space-y-2">
                <h4 className="font-semibold text-white">Investigation Notes & Response History</h4>
                <div className="max-h-36 overflow-y-auto space-y-1">
                  {(detail?.timeline_notes || []).map((n) => (
                    <div key={n.id} className="rounded border border-slate-800 bg-[#090f1d] px-3 py-1.5">
                      <span className="text-sky-300 font-semibold">{n.author_email}</span>{' '}
                      <span className="text-slate-500">({formatIST(n.created_at)}):</span>{' '}
                      <span className="text-slate-200">{n.content}</span>
                    </div>
                  ))}
                </div>
                {canInvestigate && (
                  <form onSubmit={addNote} className="flex gap-2">
                    <input value={noteText} onChange={(e) => setNoteText(e.target.value)} placeholder="Add investigation note..." className="flex-1 rounded border border-slate-700 bg-[#090f1d] px-3 py-1.5 text-slate-200" />
                    <button type="submit" className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white">Add Note</button>
                  </form>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {fpModalOpen && (
        <div onClick={() => setFpModalOpen(false)} className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
          <div onClick={(e) => e.stopPropagation()} className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0d1526] p-5 space-y-3">
            <h3 className="text-sm font-bold text-white">Mark Incident as False Positive</h3>
            <p className="text-slate-400">Provide a reason for the audit record before closing as False Positive.</p>
            <input value={fpReason} onChange={(e) => setFpReason(e.target.value)} placeholder="Reason (e.g. Authorized internal scanner)..." className="w-full rounded border border-slate-700 bg-[#090f1d] px-3 py-2 text-slate-200" />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setFpModalOpen(false)} className="rounded border border-slate-700 px-3 py-1.5 text-slate-300">Cancel</button>
              <button
                type="button"
                disabled={fpReason.trim().length < 3}
                onClick={() => { updateIncident({ status: 'False Positive', false_positive_reason: fpReason.trim() }); setFpModalOpen(false); setFpReason(''); }}
                className="rounded bg-amber-600 px-3 py-1.5 font-semibold text-white disabled:opacity-50"
              >
                Confirm False Positive
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
