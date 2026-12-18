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
  TablePagination,
  Tooltip,
} from '@mui/material';
import {
  Search,
  Activity,
  Layers,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  Clock,
  ExternalLink,
  Usb,
  Globe,
  Clipboard,
  Printer,
  FileCode,
  FileSpreadsheet,
  Cloud,
  Code2,
} from 'lucide-react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { DLPEvent, EventType, DataClassification } from '../../types';

export const EventsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { refreshKey } = useDlp();

  const [events, setEvents] = useState<DLPEvent[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<DLPEvent | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [classificationFilter, setClassificationFilter] = useState<string>('all');
  const [decisionFilter, setDecisionFilter] = useState<string>('all');

  // Pagination
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);

  // Raw JSON toggle
  const [showRawJson, setShowRawJson] = useState(false);

  useEffect(() => {
    apiService.getEvents().then(data => {
      setEvents(data);

      const idParam = searchParams.get('id');
      if (idParam) {
        const found = data.find(e => e.id === idParam);
        if (found) setSelectedEvent(found);
      }
      const endpointParam = searchParams.get('endpoint');
      if (endpointParam) {
        setSearch(endpointParam);
      }
    });
  }, [refreshKey, searchParams]);

  const filteredEvents = events.filter(evt => {
    const matchesSearch =
      evt.hostname.toLowerCase().includes(search.toLowerCase()) ||
      evt.username.toLowerCase().includes(search.toLowerCase()) ||
      evt.source.toLowerCase().includes(search.toLowerCase()) ||
      evt.destination.toLowerCase().includes(search.toLowerCase()) ||
      evt.id.toLowerCase().includes(search.toLowerCase());

    const matchesType = typeFilter === 'all' || evt.eventType === typeFilter;
    const matchesClass = classificationFilter === 'all' || evt.dataClassification === classificationFilter;
    const matchesDecision = decisionFilter === 'all' || evt.policyDecision === decisionFilter;

    return matchesSearch && matchesType && matchesClass && matchesDecision;
  });

  const getEventIcon = (type: EventType) => {
    switch (type) {
      case 'USB_STORAGE_CONNECT':
      case 'USB_FILE_WRITE':
        return <Usb size={16} color="#3b82f6" />;
      case 'BROWSER_UPLOAD':
        return <Globe size={16} color="#06b6d4" />;
      case 'CLIPBOARD_COPY':
        return <Clipboard size={16} color="#f59e0b" />;
      case 'PRINT_JOB':
        return <Printer size={16} color="#8b5cf6" />;
      case 'CLOUD_SYNC':
        return <Cloud size={16} color="#34d399" />;
      default:
        return <Activity size={16} color="#94a3b8" />;
    }
  };

  const getDecisionChip = (decision: DLPEvent['policyDecision']) => {
    switch (decision) {
      case 'blocked':
        return (
          <Chip
            size="small"
            label="BLOCKED (KERNEL)"
            sx={{ height: 22, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(239, 68, 68, 0.2)', color: '#f87171' }}
          />
        );
      case 'alerted':
        return (
          <Chip
            size="small"
            label="ALERTED"
            sx={{ height: 22, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(245, 158, 11, 0.2)', color: '#fbbf24' }}
          />
        );
      case 'allowed':
        return (
          <Chip
            size="small"
            label="ALLOWED"
            sx={{ height: 22, fontSize: '0.675rem', fontWeight: 800, bgcolor: 'rgba(16, 185, 129, 0.2)', color: '#34d399' }}
          />
        );
    }
  };

  const getClassificationChip = (classification: DataClassification) => {
    let color = '#94a3b8';
    let bg = 'rgba(148, 163, 184, 0.1)';
    if (classification.includes('PII')) { color = '#38bdf8'; bg = 'rgba(56, 189, 248, 0.15)'; }
    if (classification.includes('PCI')) { color = '#f43f5e'; bg = 'rgba(244, 63, 94, 0.15)'; }
    if (classification.includes('SOURCE')) { color = '#a855f7'; bg = 'rgba(168, 85, 247, 0.15)'; }
    if (classification.includes('HIPAA')) { color = '#10b981'; bg = 'rgba(16, 185, 129, 0.15)'; }

    return (
      <Chip
        size="small"
        label={classification.replace('_', ' ')}
        sx={{ height: 20, fontSize: '0.65rem', fontWeight: 600, color, bgcolor: bg }}
      />
    );
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Filters Toolbar */}
      <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2, alignItems: 'center' }}>
          <TextField
            size="small"
            placeholder="Search source path, destination, username, hostname, or event ID..."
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

          {/* Event Type Filter */}
          <TextField
            select
            size="small"
            value={typeFilter}
            onChange={e => setTypeFilter(e.target.value)}
            SelectProps={{ native: true }}
            sx={{ minWidth: 160, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
          >
            <option value="all">All Channels / Types</option>
            <option value="USB_FILE_WRITE">USB File Write</option>
            <option value="USB_STORAGE_CONNECT">USB Connect</option>
            <option value="BROWSER_UPLOAD">Browser Upload</option>
            <option value="CLIPBOARD_COPY">Clipboard Copy</option>
            <option value="PRINT_JOB">Print Job</option>
            <option value="CLOUD_SYNC">Cloud Sync</option>
          </TextField>

          {/* Classification Filter */}
          <TextField
            select
            size="small"
            value={classificationFilter}
            onChange={e => setClassificationFilter(e.target.value)}
            SelectProps={{ native: true }}
            sx={{ minWidth: 170, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
          >
            <option value="all">All Classifications</option>
            <option value="CONFIDENTIAL_PII">Confidential PII</option>
            <option value="PCI_FINANCIAL">PCI Financial</option>
            <option value="SOURCE_CODE">Source Code</option>
            <option value="HIPAA_HEALTH">HIPAA Health</option>
            <option value="INTELLECTUAL_PROPERTY">Intellectual Property</option>
            <option value="UNCLASSIFIED">Unclassified</option>
          </TextField>

          {/* Decision Filter */}
          <TextField
            select
            size="small"
            value={decisionFilter}
            onChange={e => setDecisionFilter(e.target.value)}
            SelectProps={{ native: true }}
            sx={{ minWidth: 150, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
          >
            <option value="all">All Decisions</option>
            <option value="blocked">Blocked</option>
            <option value="alerted">Alerted</option>
            <option value="allowed">Allowed</option>
          </TextField>

          <Box sx={{ ml: 'auto' }}>
            <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 600 }}>
              Showing {filteredEvents.length} events
            </Typography>
          </Box>
        </Box>
      </Card>

      {/* Events Table */}
      <Card sx={{ bgcolor: '#0f172a' }}>
        <TableContainer>
          <Table size="medium">
            <TableHead>
              <TableRow>
                <TableCell>Timestamp</TableCell>
                <TableCell>Channel / Event</TableCell>
                <TableCell>User & Endpoint</TableCell>
                <TableCell>Source File / Object</TableCell>
                <TableCell>Destination Target</TableCell>
                <TableCell>Data Classification</TableCell>
                <TableCell>Decision</TableCell>
                <TableCell align="right">Risk</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredEvents
                .slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage)
                .map(evt => (
                  <TableRow
                    key={evt.id}
                    hover
                    selected={selectedEvent?.id === evt.id}
                    onClick={() => { setSelectedEvent(evt); setShowRawJson(false); }}
                    sx={{ cursor: 'pointer' }}
                  >
                    <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem', whiteSpace: 'nowrap' }}>
                      {new Date(evt.timestamp).toLocaleString([], { dateStyle: 'short', timeStyle: 'medium' })}
                    </TableCell>
                    <TableCell>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                        {getEventIcon(evt.eventType)}
                        <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.775rem' }}>
                          {evt.eventType.replace('_', ' ')}
                        </Typography>
                      </Box>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                        {evt.username.split('@')[0]}
                      </Typography>
                      <Typography variant="caption" sx={{ color: '#64748b' }}>
                        {evt.hostname}
                      </Typography>
                    </TableCell>
                    <TableCell sx={{ maxWidth: 220 }}>
                      <Typography
                        variant="body2"
                        sx={{
                          color: '#cbd5e1',
                          fontSize: '0.775rem',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          fontFamily: 'monospace',
                        }}
                      >
                        {evt.source}
                      </Typography>
                    </TableCell>
                    <TableCell sx={{ maxWidth: 220 }}>
                      <Typography
                        variant="body2"
                        sx={{
                          color: '#94a3b8',
                          fontSize: '0.775rem',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {evt.destination}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      {getClassificationChip(evt.dataClassification)}
                    </TableCell>
                    <TableCell>
                      {getDecisionChip(evt.policyDecision)}
                    </TableCell>
                    <TableCell align="right">
                      <Typography
                        variant="body2"
                        sx={{
                          fontWeight: 800,
                          color: evt.riskScore > 80 ? '#ef4444' : evt.riskScore > 50 ? '#f59e0b' : '#10b981',
                        }}
                      >
                        {evt.riskScore}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
            </TableBody>
          </Table>
        </TableContainer>
        <TablePagination
          rowsPerPageOptions={[5, 10, 25]}
          component="div"
          count={filteredEvents.length}
          rowsPerPage={rowsPerPage}
          page={page}
          onPageChange={(_, newPage) => setPage(newPage)}
          onRowsPerPageChange={e => { setRowsPerPage(parseInt(e.target.value, 10)); setPage(0); }}
        />
      </Card>

      {/* Event Details Dialog */}
      <Dialog
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        maxWidth="md"
        fullWidth
        PaperProps={{
          sx: {
            bgcolor: '#0f172a',
            border: '1px solid rgba(148, 163, 184, 0.2)',
            borderRadius: 3,
          },
        }}
      >
        {selectedEvent && (
          <>
            <DialogTitle sx={{ color: '#f8fafc', display: 'flex', justifyContent: 'space-between', alignItems: 'center', pb: 1 }}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                {getEventIcon(selectedEvent.eventType)}
                <Typography variant="h6" sx={{ fontWeight: 800 }}>
                  Event Inspection: {selectedEvent.id}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1 }}>
                {getDecisionChip(selectedEvent.policyDecision)}
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<Code2 size={14} />}
                  onClick={() => setShowRawJson(prev => !prev)}
                  sx={{ borderRadius: 2, fontSize: '0.75rem' }}
                >
                  {showRawJson ? 'View UI' : 'Raw JSON'}
                </Button>
              </Box>
            </DialogTitle>

            <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 1 }}>
              {showRawJson ? (
                <Box
                  sx={{
                    p: 2,
                    bgcolor: '#060a14',
                    borderRadius: 2,
                    fontFamily: 'monospace',
                    fontSize: '0.8rem',
                    color: '#34d399',
                    overflowX: 'auto',
                    maxHeight: 400,
                  }}
                >
                  <pre style={{ margin: 0 }}>{JSON.stringify(selectedEvent, null, 2)}</pre>
                </Box>
              ) : (
                <>
                  {/* Decision Reason & Policy Banner */}
                  <Card sx={{ p: 2, bgcolor: selectedEvent.policyDecision === 'blocked' ? 'rgba(239, 68, 68, 0.08)' : 'rgba(59, 130, 246, 0.08)', border: '1px solid rgba(148, 163, 184, 0.15)' }}>
                    <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', display: 'block', mb: 0.5 }}>
                      Enforcement Reason & Rule Evidence
                    </Typography>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', mb: 1 }}>
                      {selectedEvent.decisionReason}
                    </Typography>
                    <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>
                      <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                        Matched Policy: <strong>{selectedEvent.matchedPolicyName || 'N/A'}</strong>
                      </Typography>
                      <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                        Rule ID: <code style={{ color: '#60a5fa' }}>{selectedEvent.matchedRuleId || 'RULE-DEFAULT'}</code>
                      </Typography>
                    </Box>
                  </Card>

                  {/* Metadata Grid */}
                  <Grid container spacing={2}>
                    <Grid item xs={6} sm={4}>
                      <Typography variant="caption" sx={{ color: '#64748b' }}>Timestamp</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                        {new Date(selectedEvent.timestamp).toLocaleString()}
                      </Typography>
                    </Grid>
                    <Grid item xs={6} sm={4}>
                      <Typography variant="caption" sx={{ color: '#64748b' }}>User Identity</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                        {selectedEvent.username}
                      </Typography>
                    </Grid>
                    <Grid item xs={6} sm={4}>
                      <Typography variant="caption" sx={{ color: '#64748b' }}>Endpoint Hostname</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: '#60a5fa', cursor: 'pointer' }} onClick={() => navigate(`/endpoints?id=${selectedEvent.endpointId}`)}>
                        {selectedEvent.hostname}
                      </Typography>
                    </Grid>
                    <Grid item xs={12} sm={6}>
                      <Typography variant="caption" sx={{ color: '#64748b' }}>Source Object</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 500, color: '#cbd5e1', wordBreak: 'break-all', fontFamily: 'monospace' }}>
                        {selectedEvent.source}
                      </Typography>
                    </Grid>
                    <Grid item xs={12} sm={6}>
                      <Typography variant="caption" sx={{ color: '#64748b' }}>Destination</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 500, color: '#cbd5e1', wordBreak: 'break-all' }}>
                        {selectedEvent.destination}
                      </Typography>
                    </Grid>
                  </Grid>

                  {/* Forensic Evidence Snippet */}
                  {selectedEvent.decisionEvidence && (
                    <Card sx={{ p: 2, bgcolor: '#090e1a', border: '1px solid rgba(148, 163, 184, 0.12)' }}>
                      <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 1, display: 'block' }}>
                        Forensic Inspection Evidence
                      </Typography>
                      {selectedEvent.decisionEvidence.matchedPattern && (
                        <Box sx={{ mb: 1 }}>
                          <Typography variant="caption" sx={{ color: '#64748b' }}>Pattern Match:</Typography>
                          <Typography variant="body2" sx={{ color: '#f59e0b', fontWeight: 600 }}>
                            {selectedEvent.decisionEvidence.matchedPattern}
                          </Typography>
                        </Box>
                      )}
                      {selectedEvent.decisionEvidence.sampleSnippet && (
                        <Box sx={{ mb: 1, p: 1.5, bgcolor: '#060a14', borderRadius: 1.5, border: '1px solid rgba(148, 163, 184, 0.08)' }}>
                          <Typography variant="caption" sx={{ color: '#64748b', display: 'block', mb: 0.5 }}>Redacted Sample Snippet:</Typography>
                          <Typography variant="body2" sx={{ fontFamily: 'monospace', color: '#cbd5e1', fontSize: '0.8rem' }}>
                            {selectedEvent.decisionEvidence.sampleSnippet}
                          </Typography>
                        </Box>
                      )}
                      {selectedEvent.decisionEvidence.usbDeviceDetails && (
                        <Box sx={{ p: 1.5, bgcolor: 'rgba(59, 130, 246, 0.05)', borderRadius: 1.5 }}>
                          <Typography variant="caption" sx={{ color: '#60a5fa', fontWeight: 700, display: 'block', mb: 0.5 }}>
                            Hardware USB Device Descriptor:
                          </Typography>
                          <Typography variant="caption" sx={{ color: '#cbd5e1', display: 'block' }}>
                            Vendor: {selectedEvent.decisionEvidence.usbDeviceDetails.vendor} (VID: {selectedEvent.decisionEvidence.usbDeviceDetails.vid}, PID: {selectedEvent.decisionEvidence.usbDeviceDetails.pid})
                          </Typography>
                          <Typography variant="caption" sx={{ color: '#94a3b8', fontFamily: 'monospace' }}>
                            Hardware Serial: {selectedEvent.decisionEvidence.usbDeviceDetails.serial}
                          </Typography>
                        </Box>
                      )}
                    </Card>
                  )}

                  {/* Linked Alert / Incident */}
                  <Box sx={{ display: 'flex', gap: 2 }}>
                    {selectedEvent.alertId && (
                      <Button
                        size="small"
                        variant="outlined"
                        color="error"
                        startIcon={<AlertTriangle size={14} />}
                        onClick={() => { setSelectedEvent(null); navigate(`/alerts?id=${selectedEvent.alertId}`); }}
                      >
                        Open Linked Alert ({selectedEvent.alertId})
                      </Button>
                    )}
                    {selectedEvent.incidentId && (
                      <Button
                        size="small"
                        variant="outlined"
                        color="warning"
                        startIcon={<ExternalLink size={14} />}
                        onClick={() => { setSelectedEvent(null); navigate(`/incidents?id=${selectedEvent.incidentId}`); }}
                      >
                        Open Linked Incident ({selectedEvent.incidentId})
                      </Button>
                    )}
                  </Box>
                </>
              )}
            </DialogContent>
            <DialogActions sx={{ p: 2 }}>
              <Button onClick={() => setSelectedEvent(null)}>Close</Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Box>
  );
};

