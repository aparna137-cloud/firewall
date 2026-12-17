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
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-[#2D1E18]">Incident Management & Event Correlation</h2>
          <p className="text-[#6E5045]">
            Groups related threats using evidence-based target and multi-stage correlation windows (unrelated connections stay separate).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search incident / IP..." className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
            <option value="all">All Statuses</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          {canInvestigate && (
            <>
              <select value={windowMins} onChange={(e) => setWindowMins(e.target.value)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none">
                <option value="15">15m Window</option>
                <option value="30">30m Window</option>
                <option value="60">60m Window</option>
                <option value="180">3h Window</option>
              </select>
              <button type="button" onClick={runCorrelation} className="rounded-xl bg-[#E39A7B] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#d78665]">
                Run Correlation
              </button>
            </>
          )}
        </div>
      </div>

      {msg && <p className="rounded-xl border border-[#DBB06B] bg-[#DBB06B]/20 px-3 py-2 text-[#5C3D0E] font-medium">{msg}</p>}
      {err && <p className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-3 py-2 text-[#7A1E17]">{err}</p>}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Left Incident List */}
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-3 shadow-sm space-y-2 max-h-[680px] overflow-y-auto">
          {incidents.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setSelectedId(item.id)}
              className={`w-full rounded-xl border p-3 text-left transition space-y-1.5 ${
                selectedId === item.id
                  ? 'border-[#E39A7B] bg-[#FFD3AC]/40'
                  : 'border-[#EED5BE] bg-[#FAF0E6]/60 hover:border-[#E39A7B]'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-bold text-[#9E4F30]">{item.incident_code}</span>
                <SeverityPill severity={item.severity} />
              </div>
              <p className="font-semibold text-[#2D1E18]">{item.title}</p>
              <div className="flex justify-between text-[11px] text-[#8B6A5C]">
                <span>{item.status}</span>
                <span>{item.event_count} events · {formatIST(item.last_seen)}</span>
              </div>
            </button>
          ))}
          {!incidents.length && <p className="py-8 text-center text-[#967568]">No correlated incidents found.</p>}
        </div>

        {/* Right Investigation Detail */}
        <div className="lg:col-span-2 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-4 shadow-sm space-y-4">
          {!inc ? (
            <p className="py-12 text-center text-[#967568]">Select an incident to inspect timeline, evidence, and response actions.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#EED5BE] pb-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-bold text-[#9E4F30]">{inc.incident_code}</span>
                    <SeverityPill severity={inc.severity} />
                    <span className="rounded-full border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-0.5 text-[#5C4339]">{inc.status}</span>
                    <span className="text-[#8B6A5C]">Confidence: {Math.round(Number(inc.confidence || 0.5) * 100)}%</span>
                  </div>
                  <h3 className="mt-1 text-base font-bold text-[#2D1E18]">{inc.title}</h3>
                </div>
                {canInvestigate && (
                  <div className="flex flex-wrap gap-1.5">
                    {['Under Investigation', 'Escalated'].map((st) => (
                      <button key={st} type="button" onClick={() => updateIncident({ status: st })} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-2.5 py-1 text-[#2D1E18] hover:bg-[#FFD3AC]/60">
                        {st}
                      </button>
                    ))}
                    {canManage && ['Contained', 'Resolved', 'Closed'].map((st) => (
                      <button key={st} type="button" onClick={() => updateIncident({ status: st })} className="rounded-xl border border-[#DBB06B] bg-[#DBB06B]/20 px-2.5 py-1 text-[#5C3D0E] font-medium hover:bg-[#DBB06B]/40">
                        {st}
                      </button>
                    ))}
                    {canManage && (
                      <button type="button" onClick={() => setFpModalOpen(true)} className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/50 px-2.5 py-1 text-[#7A3519] font-medium hover:bg-[#FFD3AC]/80">
                        Mark False Positive
                      </button>
                    )}
                  </div>
                )}
              </div>

              {/* Plain-English 5-Question Summary */}
              <div className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 p-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div><p className="font-semibold text-[#7A3519]">What happened?</p><p className="text-[#5C4339]">{pe.what_happened}</p></div>
                <div><p className="font-semibold text-[#7A3519]">Which system was affected?</p><p className="text-[#5C4339]">{pe.which_system_affected}</p></div>
                <div><p className="font-semibold text-[#7A3519]">Why was it detected?</p><p className="text-[#5C4339]">{pe.why_detected}</p></div>
                <div><p className="font-semibold text-[#7A3519]">What did the firewall do?</p><p className="font-medium text-[#5C3D0E]">{pe.what_firewall_did}</p></div>
                <div className="sm:col-span-2"><p className="font-semibold text-[#7A3519]">What should the administrator do next?</p><p className="text-[#5C4339]">{pe.what_admin_should_do}</p></div>
              </div>

              {/* Assignment & False Positive Banner */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/70 p-3">
                <div className="text-[#5C4339]">
                  First Seen: <strong className="text-[#2D1E18]">{formatIST(inc.first_seen)}</strong> · Last Seen: <strong className="text-[#2D1E18]">{formatIST(inc.last_seen)}</strong> · Events: <strong className="text-[#2D1E18]">{inc.event_count}</strong>
                </div>
                {canManage && (
                  <div className="flex items-center gap-1.5">
                    <input value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Assign admin email..." className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
                    <button type="button" onClick={() => updateIncident({ assigned_to: assignee })} className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/60">Assign</button>
                  </div>
                )}
              </div>

              {inc.false_positive_reason && (
                <div className="rounded-xl border border-[#E39A7B] bg-[#FFD3AC]/40 px-3 py-2 text-[#7A3519]">
                  Marked False Positive: {inc.false_positive_reason}
                </div>
              )}

              {/* Related Events Timeline */}
              <div className="space-y-1.5">
                <h4 className="font-semibold text-[#2D1E18]">Correlated Event Timeline ({(detail?.related_events || []).length})</h4>
                <div className="max-h-44 overflow-y-auto space-y-1">
                  {(detail?.related_events || []).map((ev) => (
                    <div key={ev.id} className="flex justify-between rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/60 px-3 py-1.5">
                      <span className="font-mono text-[#5C4339]">{formatIST(ev.created_at)} — {ev.attack_type} ({ev.source_ip} → {ev.destination_ip})</span>
                      <span className="text-[#7A1E17] font-semibold">{ev.enforcement_status || ev.action_taken}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Notes */}
              <div className="space-y-2">
                <h4 className="font-semibold text-[#2D1E18]">Investigation Notes & Response History</h4>
                <div className="max-h-36 overflow-y-auto space-y-1">
                  {(detail?.timeline_notes || []).map((n) => (
                    <div key={n.id} className="rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/60 px-3 py-1.5">
                      <span className="text-[#9E4F30] font-semibold">{n.author_email}</span>{' '}
                      <span className="text-[#8B6A5C]">({formatIST(n.created_at)}):</span>{' '}
                      <span className="text-[#2D1E18]">{n.content}</span>
                    </div>
                  ))}
                </div>
                {canInvestigate && (
                  <form onSubmit={addNote} className="flex gap-2">
                    <input value={noteText} onChange={(e) => setNoteText(e.target.value)} placeholder="Add investigation note..." className="flex-1 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
                    <button type="submit" className="rounded-xl bg-[#E39A7B] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#d78665]">Add Note</button>
                  </form>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {fpModalOpen && (
        <div onClick={() => setFpModalOpen(false)} className="fixed inset-0 z-50 flex items-center justify-center bg-[#2D1E18]/50 p-4 backdrop-blur-sm">
          <div onClick={(e) => e.stopPropagation()} className="w-full max-w-md rounded-2xl border border-[#E6CBB3] bg-[#FFFDF9] p-5 shadow-2xl space-y-3">
            <h3 className="text-sm font-bold text-[#2D1E18]">Mark Incident as False Positive</h3>
            <p className="text-[#6E5045]">Provide a reason for the audit record before closing as False Positive.</p>
            <input value={fpReason} onChange={(e) => setFpReason(e.target.value)} placeholder="Reason (e.g. Authorized internal scanner)..." className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-2 text-[#2D1E18] focus:border-[#E39A7B] focus:outline-none" />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setFpModalOpen(false)} className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-[#5C4339] hover:bg-[#FFD3AC]/60">Cancel</button>
              <button
                type="button"
                disabled={fpReason.trim().length < 3}
                onClick={() => { updateIncident({ status: 'False Positive', false_positive_reason: fpReason.trim() }); setFpModalOpen(false); setFpReason(''); }}
                className="rounded-xl bg-[#DBB06B] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#cfa057] disabled:opacity-50"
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
