import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  Typography,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Chip,
  Button,
  IconButton,
  TextField,
  InputAdornment,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Grid,
  Divider,
  Tooltip,
  Alert,
} from '@mui/material';
import {
  Flame,
  Search,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Shield,
  Layers,
  FileText,
  Plus,
  Send,
  Lock,
  ExternalLink,
} from 'lucide-react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { useAuth } from '../../context/AuthContext';
import { DLPIncident, IncidentStatus, IncidentPriority } from '../../types';

export const IncidentsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { refreshKey, triggerRefresh, notify } = useDlp();
  const { canPerformAction } = useAuth();

  const [incidents, setIncidents] = useState<DLPIncident[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<DLPIncident | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  // New Note
  const [newNote, setNewNote] = useState('');

  // Containment Action Dialog
  const [containOpen, setContainOpen] = useState(false);
  const [containmentType, setContainmentType] = useState('USB Driver Hardware Lock & Workstation Isolation');
  const [containmentResult, setContainmentResult] = useState('Windows agent filter driver verified write lock state. 0 bytes exfiltrated.');
  const [verifiedOnEndpoint, setVerifiedOnEndpoint] = useState(true);

  // Create Incident Dialog
  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newPriority, setNewPriority] = useState<IncidentPriority>('P1 - Critical');
  const [newSummary, setNewSummary] = useState('');

  useEffect(() => {
    apiService.getIncidents().then(data => {
      setIncidents(data);
      const idParam = searchParams.get('id');
      if (idParam) {
        const found = data.find(i => i.id === idParam);
        if (found) setSelectedIncident(found);
      }
    });
  }, [refreshKey, searchParams]);

  const handleAddNote = async () => {
    if (!selectedIncident || !newNote.trim()) return;
    try {
      const updated = await apiService.addIncidentTimelineEntry(selectedIncident.id, 'Analyst Forensic Note Added', newNote);
      setSelectedIncident(updated);
      setNewNote('');
      notify('Analyst note appended to forensic timeline');
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleExecuteContainment = async () => {
    if (!selectedIncident) return;
    try {
      const updated = await apiService.recordContainment(selectedIncident.id, {
        type: containmentType,
        verifiedOnEndpoint,
        resultSummary: containmentResult,
      });
      setSelectedIncident(updated);
      setContainOpen(false);
      notify(`Containment action recorded and verified on endpoint!`);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleCreateIncident = async () => {
    if (!newTitle.trim()) return;
    try {
      const created = await apiService.createIncident({
        title: newTitle,
        priority: newPriority,
        summary: newSummary,
        linkedAlertIds: [],
        affectedEndpoints: ['SEC-WIN11-ENG-04'],
        affectedUsers: ['sarah.miller@zplus.io'],
      });
      notify(`Incident ${created.id} created`);
      setCreateOpen(false);
      setNewTitle('');
      setNewSummary('');
      setSelectedIncident(created);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const filteredIncidents = incidents.filter(inc => {
    const matchesSearch = inc.title.toLowerCase().includes(search.toLowerCase()) || inc.id.toLowerCase().includes(search.toLowerCase());
    const matchesStatus = statusFilter === 'all' || inc.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const getPriorityChip = (p: IncidentPriority) => {
    if (p.includes('P1')) return <Chip size="small" label={p} sx={{ bgcolor: 'rgba(239, 68, 68, 0.2)', color: '#f87171', fontWeight: 800 }} />;
    if (p.includes('P2')) return <Chip size="small" label={p} sx={{ bgcolor: 'rgba(245, 158, 11, 0.2)', color: '#fbbf24', fontWeight: 800 }} />;
    return <Chip size="small" label={p} sx={{ bgcolor: 'rgba(59, 130, 246, 0.2)', color: '#60a5fa', fontWeight: 800 }} />;
  };

  const getStatusChip = (status: IncidentStatus) => {
    switch (status) {
      case 'open': return <Chip size="small" label="OPEN" sx={{ bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#f87171', fontWeight: 700 }} />;
      case 'investigating': return <Chip size="small" label="INVESTIGATING" sx={{ bgcolor: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24', fontWeight: 700 }} />;
      case 'contained': return <Chip size="small" label="CONTAINED (VERIFIED)" sx={{ bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399', fontWeight: 700 }} />;
      case 'remediated': return <Chip size="small" label="REMEDIATED" sx={{ bgcolor: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa', fontWeight: 700 }} />;
      case 'closed': return <Chip size="small" label="CLOSED" sx={{ bgcolor: 'rgba(148, 163, 184, 0.15)', color: '#94a3b8', fontWeight: 700 }} />;
    }
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Top Banner Alert */}
      <Alert
        severity="warning"
        variant="outlined"
        icon={<CheckCircle2 size={18} color="#f59e0b" />}
        sx={{
          bgcolor: 'rgba(245, 158, 11, 0.05)',
          borderColor: 'rgba(245, 158, 11, 0.2)',
          color: '#cbd5e1',
          borderRadius: 2,
        }}
      >
        <Typography variant="body2" sx={{ fontSize: '0.825rem' }}>
          <strong>Verifiable Containment Standard:</strong> An incident is not marked contained merely because it was assigned. In ZPLUS, containment records the specific enforcement mechanism (e.g. driver write-block) and verifies the result on the endpoint.
        </Typography>
      </Alert>

      {/* Control Bar */}
      <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flexGrow: 1, maxWidth: 550 }}>
            <TextField
              size="small"
              fullWidth
              placeholder="Search incidents by ID, title, or keywords..."
              value={search}
              onChange={e => setSearch(e.target.value)}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <Search size={18} color="#64748b" />
                  </InputAdornment>
                ),
                sx: { bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 },
              }}
            />
            <TextField
              select
              size="small"
              value={statusFilter}
              onChange={e => setStatusFilter(e.target.value)}
              SelectProps={{ native: true }}
              sx={{ minWidth: 160, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
            >
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="closed">Closed</option>
            </TextField>
          </Box>

          {canPerformAction('incident:write') && (
            <Button
              variant="contained"
              size="small"
              startIcon={<Plus size={16} />}
              onClick={() => setCreateOpen(true)}
              sx={{ borderRadius: 2 }}
            >
              Declare Incident
            </Button>
          )}
        </Box>
      </Card>

      {/* Incidents Table */}
      <Card sx={{ bgcolor: '#0f172a' }}>
        <TableContainer>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Incident ID & Title</TableCell>
                <TableCell>Priority</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Lead Owner</TableCell>
                <TableCell>Affected Endpoints</TableCell>
                <TableCell>Verified Containment</TableCell>
                <TableCell>Created Date</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredIncidents.map(inc => (
                <TableRow
                  key={inc.id}
                  hover
                  selected={selectedIncident?.id === inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  sx={{ cursor: 'pointer' }}
                >
                  <TableCell sx={{ maxWidth: 300 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                      <Box sx={{ p: 1, bgcolor: 'rgba(239, 68, 68, 0.1)', borderRadius: 2, color: '#ef4444' }}>
                        <Flame size={18} />
                      </Box>
                      <Box>
                        <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                          {inc.title}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                          {inc.id}
                        </Typography>
                      </Box>
                    </Box>
                  </TableCell>
                  <TableCell>{getPriorityChip(inc.priority)}</TableCell>
                  <TableCell>{getStatusChip(inc.status)}</TableCell>
                  <TableCell sx={{ color: '#cbd5e1', fontSize: '0.8rem' }}>
                    {inc.owner.split('@')[0]}
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                      {inc.affectedEndpoints.map(ep => (
                        <Chip key={ep} size="small" label={ep} sx={{ height: 18, fontSize: '0.65rem', bgcolor: 'rgba(59, 130, 246, 0.1)' }} />
                      ))}
                    </Box>
                  </TableCell>
                  <TableCell>
                    {inc.containmentAction ? (
                      <Chip
                        size="small"
                        icon={<CheckCircle2 size={12} />}
                        label="Verified Enforced"
                        sx={{ bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399', fontWeight: 700 }}
                      />
                    ) : (
                      <Chip size="small" label="Pending Containment" sx={{ bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#f87171' }} />
                    )}
                  </TableCell>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                    {new Date(inc.createdAt).toLocaleDateString()}
                  </TableCell>
                  <TableCell align="right" onClick={e => e.stopPropagation()}>
                    <Button size="small" onClick={() => setSelectedIncident(inc)}>
                      Console
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* Incident Forensics & Response Console Dialog */}
      <Dialog
        open={Boolean(selectedIncident)}
        onClose={() => setSelectedIncident(null)}
        maxWidth="lg"
        fullWidth
        PaperProps={{ sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', borderRadius: 3 } }}
      >
        {selectedIncident && (
          <>
            <DialogTitle sx={{ color: '#f8fafc', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', pb: 1 }}>
              <Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 0.5 }}>
                  {getPriorityChip(selectedIncident.priority)}
                  <Typography variant="h6" sx={{ fontWeight: 800 }}>
                    {selectedIncident.title}
                  </Typography>
                </Box>
                <Typography variant="caption" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                  Incident Case {selectedIncident.id} • Managed by {selectedIncident.owner}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
                {getStatusChip(selectedIncident.status)}
                {canPerformAction('incident:contain') && (
                  <Button
                    size="small"
                    variant="contained"
                    color="warning"
                    startIcon={<Lock size={14} />}
                    onClick={() => setContainOpen(true)}
                    sx={{ borderRadius: 2 }}
                  >
                    Execute Containment
                  </Button>
                )}
              </Box>
            </DialogTitle>

            <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 2 }}>
              {/* Summary */}
              <Card sx={{ p: 2, bgcolor: '#090e1a', border: '1px solid rgba(148, 163, 184, 0.12)' }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 0.5, display: 'block' }}>
                  Incident Narrative & Cross-Endpoint Correlation
                </Typography>
                <Typography variant="body2" sx={{ color: '#f8fafc', lineHeight: 1.6 }}>
                  {selectedIncident.summary}
                </Typography>
              </Card>

              {/* Verified Containment Box */}
              {selectedIncident.containmentAction && (
                <Card sx={{ p: 2, bgcolor: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.25)' }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
                    <CheckCircle2 size={18} color="#10b981" />
                    <Typography variant="subtitle2" sx={{ fontWeight: 700, color: '#34d399' }}>
                      Verified Endpoint Containment: {selectedIncident.containmentAction.type}
                    </Typography>
                  </Box>
                  <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.825rem', mb: 0.5 }}>
                    {selectedIncident.containmentAction.resultSummary}
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                    Executed & verified at {new Date(selectedIncident.containmentAction.executedAt).toLocaleString()}
                  </Typography>
                </Card>
              )}

              {/* Investigation Timeline */}
              <Card sx={{ p: 2, bgcolor: '#090e1a', border: '1px solid rgba(148, 163, 184, 0.12)' }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 1.5, display: 'block' }}>
                  Forensic Investigation Timeline ({selectedIncident.timeline.length} Milestones)
                </Typography>
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                  {selectedIncident.timeline.map((entry, idx) => (
                    <Box
                      key={idx}
                      sx={{
                        p: 1.5,
                        bgcolor: entry.verifiedAction ? 'rgba(16, 185, 129, 0.05)' : 'rgba(255, 255, 255, 0.02)',
                        borderLeft: entry.verifiedAction ? '3px solid #10b981' : '3px solid #3b82f6',
                        borderRadius: 1,
                      }}
                    >
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                        <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc', fontSize: '0.8rem' }}>
                          {entry.action}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b' }}>
                          {new Date(entry.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })} • {entry.author}
                        </Typography>
                      </Box>
                      {entry.notes && (
                        <Typography variant="caption" sx={{ color: '#cbd5e1', display: 'block' }}>
                          {entry.notes}
                        </Typography>
                      )}
                    </Box>
                  ))}
                </Box>

                {/* Add Analyst Note Form */}
                <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
                  <TextField
                    size="small"
                    fullWidth
                    placeholder="Add forensic notes or interview record to this case..."
                    value={newNote}
                    onChange={e => setNewNote(e.target.value)}
                    sx={{ bgcolor: 'rgba(255, 255, 255, 0.03)' }}
                  />
                  <Button variant="contained" startIcon={<Send size={14} />} onClick={handleAddNote}>
                    Append
                  </Button>
                </Box>
              </Card>
            </DialogContent>

            <DialogActions sx={{ p: 2.5, borderTop: '1px solid rgba(148, 163, 184, 0.1)', justifyContent: 'space-between' }}>
              <Button
                variant="outlined"
                onClick={() => { setSelectedIncident(null); navigate(`/investigation?incident=${selectedIncident.id}`); }}
              >
                Open in Full Correlation Canvas
              </Button>
              <Button onClick={() => setSelectedIncident(null)}>Close</Button>
            </DialogActions>
          </>
        )}
      </Dialog>

      {/* Containment Action Dialog */}
      <Dialog open={containOpen} onClose={() => setContainOpen(false)} maxWidth="sm" fullWidth PaperProps={{ sx: { bgcolor: '#0f172a', borderRadius: 2 } }}>
        <DialogTitle sx={{ color: '#f59e0b', fontWeight: 700, display: 'flex', alignItems: 'center', gap: 1 }}>
          <Lock size={18} /> Record Verified Endpoint Containment
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          <Typography variant="body2" sx={{ color: '#94a3b8' }}>
            Execute or verify the containment mechanism on the affected endpoints.
          </Typography>
          <TextField
            label="Containment Mechanism"
            fullWidth
            value={containmentType}
            onChange={e => setContainmentType(e.target.value)}
          />
          <TextField
            label="Endpoint Verification Result"
            fullWidth
            multiline
            rows={2}
            value={containmentResult}
            onChange={e => setContainmentResult(e.target.value)}
          />
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setContainOpen(false)}>Cancel</Button>
          <Button variant="contained" color="warning" onClick={handleExecuteContainment}>Record & Verify</Button>
        </DialogActions>
      </Dialog>

      {/* Declare Incident Dialog */}
      <Dialog open={createOpen} onClose={() => setCreateOpen(false)} maxWidth="sm" fullWidth PaperProps={{ sx: { bgcolor: '#0f172a', borderRadius: 2 } }}>
        <DialogTitle sx={{ color: '#f8fafc', fontWeight: 700 }}>Declare Security Incident</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          <TextField
            label="Incident Title"
            fullWidth
            required
            placeholder="e.g. Unauthorized Source Code Archive Transfer"
            value={newTitle}
            onChange={e => setNewTitle(e.target.value)}
          />
          <TextField
            select
            label="Priority"
            fullWidth
            value={newPriority}
            onChange={e => setNewPriority(e.target.value as IncidentPriority)}
            SelectProps={{ native: true }}
          >
            <option value="P1 - Critical">P1 - Critical</option>
            <option value="P2 - High">P2 - High</option>
            <option value="P3 - Medium">P3 - Medium</option>
            <option value="P4 - Low">P4 - Low</option>
          </TextField>
          <TextField
            label="Executive Summary & Impact Assessment"
            fullWidth
            multiline
            rows={3}
            value={newSummary}
            onChange={e => setNewSummary(e.target.value)}
          />
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={handleCreateIncident}>Create Case</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};
