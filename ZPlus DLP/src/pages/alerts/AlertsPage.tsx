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
} from '@mui/material';
import {
  AlertTriangle,
  Search,
  CheckCircle2,
  UserCheck,
  Flame,
  Clock,
  Shield,
  Layers,
  FileText,
  ExternalLink,
} from 'lucide-react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { useAuth } from '../../context/AuthContext';
import { DLPAlert, AlertStatus, SeverityLevel } from '../../types';

export const AlertsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { refreshKey, triggerRefresh, notify } = useDlp();
  const { canPerformAction, currentUser } = useAuth();

  const [alerts, setAlerts] = useState<DLPAlert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<DLPAlert | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  // Quick Action Dialogs
  const [assignOpen, setAssignOpen] = useState(false);
  const [assigneeEmail, setAssigneeEmail] = useState('');
  const [resolveOpen, setResolveOpen] = useState(false);
  const [resolutionNotes, setResolutionNotes] = useState('');

  useEffect(() => {
    apiService.getAlerts().then(data => {
      setAlerts(data);
      const idParam = searchParams.get('id');
      if (idParam) {
        const found = data.find(a => a.id === idParam);
        if (found) setSelectedAlert(found);
      }
      const sevParam = searchParams.get('severity');
      if (sevParam) {
        setSeverityFilter(sevParam);
      }
    });
  }, [refreshKey, searchParams]);

  const handleUpdateStatus = async (status: AlertStatus, notes?: string, assigned?: string) => {
    if (!selectedAlert) return;
    try {
      const updated = await apiService.updateAlertStatus(selectedAlert.id, status, notes, assigned);
      setSelectedAlert(updated);
      notify(`Alert ${updated.id} status updated to ${status.toUpperCase()}`);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleAssign = async () => {
    if (!selectedAlert || !assigneeEmail.trim()) return;
    await handleUpdateStatus('in_review', undefined, assigneeEmail);
    setAssignOpen(false);
  };

  const handleResolve = async () => {
    if (!selectedAlert || !resolutionNotes.trim()) return;
    await handleUpdateStatus('resolved', resolutionNotes);
    setResolveOpen(false);
    setResolutionNotes('');
  };

  const filteredAlerts = alerts.filter(alt => {
    const matchesSearch =
      alt.title.toLowerCase().includes(search.toLowerCase()) ||
      alt.hostname.toLowerCase().includes(search.toLowerCase()) ||
      alt.username.toLowerCase().includes(search.toLowerCase()) ||
      alt.id.toLowerCase().includes(search.toLowerCase());

    const matchesSev = severityFilter === 'all' || alt.severity === severityFilter;
    const matchesStat = statusFilter === 'all' || alt.status === statusFilter;

    return matchesSearch && matchesSev && matchesStat;
  });

  const getSeverityChip = (sev: SeverityLevel) => {
    switch (sev) {
      case 'critical':
        return <Chip size="small" label="CRITICAL" sx={{ height: 20, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(239, 68, 68, 0.2)', color: '#f87171' }} />;
      case 'high':
        return <Chip size="small" label="HIGH" sx={{ height: 20, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(245, 158, 11, 0.2)', color: '#fbbf24' }} />;
      case 'medium':
        return <Chip size="small" label="MEDIUM" sx={{ height: 20, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(59, 130, 246, 0.2)', color: '#60a5fa' }} />;
      case 'low':
        return <Chip size="small" label="LOW" sx={{ height: 20, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(16, 185, 129, 0.2)', color: '#34d399' }} />;
      default:
        return <Chip size="small" label="INFO" sx={{ height: 20, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(148, 163, 184, 0.2)', color: '#94a3b8' }} />;
    }
  };

  const getStatusChip = (status: AlertStatus) => {
    switch (status) {
      case 'new':
        return <Chip size="small" label="NEW" sx={{ height: 20, fontSize: '0.675rem', bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#f87171', fontWeight: 700 }} />;
      case 'in_review':
        return <Chip size="small" label="IN REVIEW" sx={{ height: 20, fontSize: '0.675rem', bgcolor: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24', fontWeight: 700 }} />;
      case 'triaged':
        return <Chip size="small" label="TRIAGED" sx={{ height: 20, fontSize: '0.675rem', bgcolor: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa', fontWeight: 700 }} />;
      case 'resolved':
        return <Chip size="small" label="RESOLVED" sx={{ height: 20, fontSize: '0.675rem', bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399', fontWeight: 700 }} />;
      case 'false_positive':
        return <Chip size="small" label="FALSE POSITIVE" sx={{ height: 20, fontSize: '0.675rem', bgcolor: 'rgba(148, 163, 184, 0.15)', color: '#94a3b8', fontWeight: 700 }} />;
    }
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Control Bar */}
      <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2, alignItems: 'center' }}>
          <TextField
            size="small"
            placeholder="Search alerts by title, user, hostname, or alert ID..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <Search size={18} color="#64748b" />
                </InputAdornment>
              ),
              sx: { bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2, minWidth: 320 },
            }}
          />

          <TextField
            select
            size="small"
            value={severityFilter}
            onChange={e => setSeverityFilter(e.target.value)}
            SelectProps={{ native: true }}
            sx={{ minWidth: 150, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </TextField>

          <TextField
            select
            size="small"
            value={statusFilter}
            onChange={e => setStatusFilter(e.target.value)}
            SelectProps={{ native: true }}
            sx={{ minWidth: 150, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
          >
            <option value="all">All Statuses</option>
            <option value="new">New</option>
            <option value="in_review">In Review</option>
            <option value="triaged">Triaged</option>
            <option value="resolved">Resolved</option>
          </TextField>

          <Box sx={{ ml: 'auto' }}>
            <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 600 }}>
              Showing {filteredAlerts.length} alerts
            </Typography>
          </Box>
        </Box>
      </Card>

      {/* Alerts Table */}
      <Card sx={{ bgcolor: '#0f172a' }}>
        <TableContainer>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Alert ID & Title</TableCell>
                <TableCell>Severity</TableCell>
                <TableCell>Risk Score</TableCell>
                <TableCell>Endpoint & User</TableCell>
                <TableCell>Triggered Policy</TableCell>
                <TableCell>Time</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Assigned</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredAlerts.map(alt => (
                <TableRow
                  key={alt.id}
                  hover
                  selected={selectedAlert?.id === alt.id}
                  onClick={() => setSelectedAlert(alt)}
                  sx={{ cursor: 'pointer' }}
                >
                  <TableCell sx={{ maxWidth: 280 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                      <Box sx={{ p: 1, bgcolor: alt.severity === 'critical' ? 'rgba(239, 68, 68, 0.1)' : 'rgba(245, 158, 11, 0.1)', borderRadius: 2, color: alt.severity === 'critical' ? '#ef4444' : '#f59e0b' }}>
                        <AlertTriangle size={18} />
                      </Box>
                      <Box>
                        <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                          {alt.title}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                          {alt.id}
                        </Typography>
                      </Box>
                    </Box>
                  </TableCell>
                  <TableCell>{getSeverityChip(alt.severity)}</TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 800, color: alt.riskScore > 80 ? '#ef4444' : '#f59e0b' }}>
                      {alt.riskScore}/100
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ color: '#f8fafc', fontWeight: 600, fontSize: '0.8rem' }}>
                      {alt.hostname}
                    </Typography>
                    <Typography variant="caption" sx={{ color: '#64748b' }}>
                      {alt.username.split('@')[0]}
                    </Typography>
                  </TableCell>
                  <TableCell sx={{ maxWidth: 200 }}>
                    <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.775rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {alt.matchedPolicyName}
                    </Typography>
                  </TableCell>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem', whiteSpace: 'nowrap' }}>
                    {new Date(alt.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </TableCell>
                  <TableCell>{getStatusChip(alt.status)}</TableCell>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                    {alt.assignedTo ? alt.assignedTo.split('@')[0] : 'Unassigned'}
                  </TableCell>
                  <TableCell align="right" onClick={e => e.stopPropagation()}>
                    <Button size="small" onClick={() => setSelectedAlert(alt)} sx={{ fontSize: '0.75rem' }}>
                      Investigate
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* Alert Investigation Dialog */}
      <Dialog
        open={Boolean(selectedAlert)}
        onClose={() => setSelectedAlert(null)}
        maxWidth="md"
        fullWidth
        PaperProps={{ sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', borderRadius: 3 } }}
      >
        {selectedAlert && (
          <>
            <DialogTitle sx={{ color: '#f8fafc', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', pb: 1 }}>
              <Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 0.5 }}>
                  {getSeverityChip(selectedAlert.severity)}
                  <Typography variant="h6" sx={{ fontWeight: 800 }}>
                    {selectedAlert.title}
                  </Typography>
                </Box>
                <Typography variant="caption" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                  {selectedAlert.id} • Detected on {new Date(selectedAlert.timestamp).toLocaleString()}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1 }}>
                {getStatusChip(selectedAlert.status)}
              </Box>
            </DialogTitle>

            <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 2 }}>
              {/* Description */}
              <Card sx={{ p: 2, bgcolor: '#090e1a', border: '1px solid rgba(148, 163, 184, 0.12)' }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 0.5, display: 'block' }}>
                  Alert Summary & Detection Reason
                </Typography>
                <Typography variant="body2" sx={{ color: '#f8fafc', lineHeight: 1.6 }}>
                  {selectedAlert.description}
                </Typography>
              </Card>

              {/* Explainable Risk Scoring Box */}
              <Card sx={{ p: 2, bgcolor: 'rgba(239, 68, 68, 0.05)', border: '1px solid rgba(239, 68, 68, 0.2)' }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700, color: '#f87171' }}>
                    Explainable Risk Assessment: {selectedAlert.riskScore}/100
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                    Transparent Weighted Model
                  </Typography>
                </Box>
                <Grid container spacing={2}>
                  <Grid item xs={3}>
                    <Typography variant="caption" sx={{ color: '#64748b' }}>Data Sensitivity</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>+40 pts (High PII/Keys)</Typography>
                  </Grid>
                  <Grid item xs={3}>
                    <Typography variant="caption" sx={{ color: '#64748b' }}>Channel Exposure</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>+30 pts (USB/Anon Host)</Typography>
                  </Grid>
                  <Grid item xs={3}>
                    <Typography variant="caption" sx={{ color: '#64748b' }}>Endpoint Context</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>+15 pts (Prod Server)</Typography>
                  </Grid>
                  <Grid item xs={3}>
                    <Typography variant="caption" sx={{ color: '#64748b' }}>User Anomaly</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>+9 pts (Off-hours)</Typography>
                  </Grid>
                </Grid>
              </Card>

              {/* Recommended Next Steps */}
              <Box sx={{ p: 2, bgcolor: 'rgba(59, 130, 246, 0.08)', borderRadius: 2, border: '1px solid rgba(59, 130, 246, 0.2)' }}>
                <Typography variant="caption" sx={{ color: '#60a5fa', fontWeight: 700, textTransform: 'uppercase', mb: 0.5, display: 'block' }}>
                  Recommended Remediation Action
                </Typography>
                <Typography variant="body2" sx={{ color: '#cbd5e1' }}>
                  {selectedAlert.recommendation}
                </Typography>
              </Box>

              {/* Linked Incident */}
              {selectedAlert.incidentId && (
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', p: 1.5, bgcolor: '#060a14', borderRadius: 2 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <Flame size={16} color="#f59e0b" />
                    <Typography variant="body2" sx={{ color: '#f8fafc', fontWeight: 600 }}>
                      Linked to Active Incident: {selectedAlert.incidentId}
                    </Typography>
                  </Box>
                  <Button
                    size="small"
                    onClick={() => { setSelectedAlert(null); navigate(`/incidents?id=${selectedAlert.incidentId}`); }}
                    endIcon={<ExternalLink size={14} />}
                  >
                    View Incident
                  </Button>
                </Box>
              )}
            </DialogContent>

            <DialogActions sx={{ p: 2.5, borderTop: '1px solid rgba(148, 163, 184, 0.1)', justifyContent: 'space-between' }}>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => { setSelectedAlert(null); navigate(`/investigation?target=${selectedAlert.username}`); }}
                >
                  Open in Investigation Console
                </Button>
              </Box>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button size="small" variant="outlined" onClick={() => setAssignOpen(true)}>
                  Assign Analyst
                </Button>
                <Button size="small" variant="contained" color="success" onClick={() => setResolveOpen(true)}>
                  Resolve Alert
                </Button>
                <Button size="small" onClick={() => setSelectedAlert(null)}>
                  Close
                </Button>
              </Box>
            </DialogActions>
          </>
        )}
      </Dialog>

      {/* Assign Dialog */}
      <Dialog open={assignOpen} onClose={() => setAssignOpen(false)} maxWidth="xs" fullWidth PaperProps={{ sx: { bgcolor: '#0f172a', borderRadius: 2 } }}>
        <DialogTitle sx={{ color: '#f8fafc', fontWeight: 700 }}>Assign Alert to SOC Analyst</DialogTitle>
        <DialogContent>
          <TextField
            autoFocus
            fullWidth
            label="Analyst Email"
            placeholder="e.g. alex.kumar@zplus.io"
            value={assigneeEmail}
            onChange={e => setAssigneeEmail(e.target.value)}
            sx={{ mt: 1 }}
          />
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setAssignOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={handleAssign}>Assign</Button>
        </DialogActions>
      </Dialog>

      {/* Resolve Dialog */}
      <Dialog open={resolveOpen} onClose={() => setResolveOpen(false)} maxWidth="sm" fullWidth PaperProps={{ sx: { bgcolor: '#0f172a', borderRadius: 2 } }}>
        <DialogTitle sx={{ color: '#10b981', fontWeight: 700 }}>Resolve Security Alert</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: '#94a3b8', mb: 2 }}>
            Record closure findings and verification evidence before marking this alert resolved.
          </Typography>
          <TextField
            fullWidth
            multiline
            rows={3}
            label="Resolution & Forensic Notes"
            placeholder="e.g. Verified with user manager. File write was blocked by Windows driver. User warned regarding USB policy."
            value={resolutionNotes}
            onChange={e => setResolutionNotes(e.target.value)}
          />
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setResolveOpen(false)}>Cancel</Button>
          <Button variant="contained" color="success" onClick={handleResolve}>Confirm Resolution</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

