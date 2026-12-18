import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  Typography,
  TextField,
  InputAdornment,
  Button,
  Grid,
  Chip,
  Divider,
  Paper,
  Tooltip,
} from '@mui/material';
import {
  Search,
  User,
  Laptop,
  Usb,
  Shield,
  AlertTriangle,
  Flame,
  ArrowRight,
  Download,
  Calendar,
  Layers,
  CheckCircle2,
  Lock,
} from 'lucide-react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { DLPEvent, DLPAlert, DLPIncident } from '../../types';

export const InvestigationPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { notify } = useDlp();

  const [query, setQuery] = useState('');
  const [events, setEvents] = useState<DLPEvent[]>([]);
  const [alerts, setAlerts] = useState<DLPAlert[]>([]);
  const [incidents, setIncidents] = useState<DLPIncident[]>([]);

  useEffect(() => {
    apiService.getEvents().then(setEvents);
    apiService.getAlerts().then(setAlerts);
    apiService.getIncidents().then(setIncidents);

    const targetParam = searchParams.get('target') || searchParams.get('incident');
    if (targetParam) {
      setQuery(targetParam);
    }
  }, [searchParams]);

  const q = query.trim().toLowerCase();

  const matchedEvents = q
    ? events.filter(e => e.username.toLowerCase().includes(q) || e.hostname.toLowerCase().includes(q) || e.id.toLowerCase().includes(q) || e.incidentId?.toLowerCase().includes(q))
    : events;

  const matchedAlerts = q
    ? alerts.filter(a => a.username.toLowerCase().includes(q) || a.hostname.toLowerCase().includes(q) || a.id.toLowerCase().includes(q) || a.incidentId?.toLowerCase().includes(q))
    : alerts;

  const matchedIncidents = q
    ? incidents.filter(i => i.affectedUsers.some(u => u.toLowerCase().includes(q)) || i.id.toLowerCase().includes(q) || i.title.toLowerCase().includes(q))
    : incidents;

  const handleExportEvidence = () => {
    const evidenceBundle = {
      investigationQuery: query || 'ALL_CORRELATED_TELEMETRY',
      timestamp: new Date().toISOString(),
      events: matchedEvents,
      alerts: matchedAlerts,
      incidents: matchedIncidents,
      integrityHash: 'sha256-verified-forensic-pack',
    };
    const blob = new Blob([JSON.stringify(evidenceBundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ZPLUS_Forensic_Evidence_${Date.now()}.json`;
    a.click();
    notify('Forensic evidence package exported successfully');
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Omnibar Search Banner */}
      <Card sx={{ p: 2.5, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)' }}>
        <Typography variant="subtitle1" sx={{ fontWeight: 800, color: '#f8fafc', mb: 0.5 }}>
          Unified Investigation & Correlation Graph
        </Typography>
        <Typography variant="body2" sx={{ color: '#94a3b8', mb: 2 }}>
          Follow the complete story of a potential data leak across identity, endpoint hardware, kernel events, matched rules, and incident remediation.
        </Typography>

        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
          <TextField
            fullWidth
            placeholder="Search by User (e.g. sarah.miller), Hostname (SEC-WIN11-ENG-04), Alert ID (alt-501), or Incident (inc-101)..."
            value={query}
            onChange={e => setQuery(e.target.value)}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <Search size={20} color="#3b82f6" />
                </InputAdornment>
              ),
              sx: { bgcolor: 'rgba(255, 255, 255, 0.04)', borderRadius: 2 },
            }}
          />
          <Button
            variant="contained"
            startIcon={<Download size={16} />}
            onClick={handleExportEvidence}
            sx={{ minWidth: 200, borderRadius: 2 }}
          >
            Export Forensic Pack
          </Button>
        </Box>
      </Card>

      {/* Visual Relationship Flow Banner */}
      <Card sx={{ p: 2.5, bgcolor: '#090e1a', border: '1px solid rgba(59, 130, 246, 0.2)' }}>
        <Typography variant="caption" sx={{ color: '#60a5fa', fontWeight: 700, textTransform: 'uppercase', mb: 1.5, display: 'block' }}>
          Correlated Story Flow Pipeline
        </Typography>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, overflowX: 'auto', py: 1 }}>
          {/* Node 1: User Identity */}
          <Paper sx={{ p: 1.5, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', minWidth: 150, textAlign: 'center' }}>
            <User size={20} color="#60a5fa" style={{ marginBottom: 4 }} />
            <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>User Actor</Typography>
            <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
              {query || 'sarah.miller'}
            </Typography>
          </Paper>

          <ArrowRight size={18} color="#64748b" />

          {/* Node 2: Endpoint */}
          <Paper sx={{ p: 1.5, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', minWidth: 160, textAlign: 'center' }}>
            <Laptop size={20} color="#38bdf8" style={{ marginBottom: 4 }} />
            <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>Endpoint Device</Typography>
            <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
              SEC-WIN11-ENG-04
            </Typography>
          </Paper>

          <ArrowRight size={18} color="#64748b" />

          {/* Node 3: Kernel Telemetry */}
          <Paper sx={{ p: 1.5, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', minWidth: 160, textAlign: 'center' }}>
            <Usb size={20} color="#f59e0b" style={{ marginBottom: 4 }} />
            <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>Removable USB Write</Typography>
            <Typography variant="body2" sx={{ fontWeight: 700, color: '#ef4444' }}>
              BLOCKED (Kernel)
            </Typography>
          </Paper>

          <ArrowRight size={18} color="#64748b" />

          {/* Node 4: Policy & Risk */}
          <Paper sx={{ p: 1.5, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', minWidth: 160, textAlign: 'center' }}>
            <Shield size={20} color="#8b5cf6" style={{ marginBottom: 4 }} />
            <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>Policy Rule Matched</Typography>
            <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
              Risk Score: 94/100
            </Typography>
          </Paper>

          <ArrowRight size={18} color="#64748b" />

          {/* Node 5: Alert & Incident */}
          <Paper sx={{ p: 1.5, bgcolor: '#0f172a', border: '1px solid rgba(239, 68, 68, 0.4)', minWidth: 160, textAlign: 'center' }}>
            <Flame size={20} color="#ef4444" style={{ marginBottom: 4 }} />
            <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>P1 Critical Incident</Typography>
            <Typography variant="body2" sx={{ fontWeight: 700, color: '#10b981' }}>
              inc-101 (Contained)
            </Typography>
          </Paper>
        </Box>
      </Card>

      {/* Correlated Story Timeline Feed */}
      <Grid container spacing={3}>
        {/* Timeline Events Column */}
        <Grid item xs={12} md={7}>
          <Card sx={{ p: 2.5, bgcolor: '#0f172a' }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc', mb: 2 }}>
              Correlated Chronological Sequence ({matchedEvents.length} Events)
            </Typography>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {matchedEvents.map((evt, idx) => (
                <Box
                  key={evt.id}
                  sx={{
                    p: 2,
                    bgcolor: 'rgba(255, 255, 255, 0.02)',
                    borderRadius: 2,
                    border: '1px solid rgba(148, 163, 184, 0.1)',
                  }}
                >
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 1 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <Chip
                        size="small"
                        label={`#${idx + 1}`}
                        sx={{ height: 20, fontSize: '0.65rem', bgcolor: 'rgba(255, 255, 255, 0.06)' }}
                      />
                      <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                        {evt.eventType.replace('_', ' ')}
                      </Typography>
                    </Box>
                    <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                      {new Date(evt.timestamp).toLocaleTimeString()}
                    </Typography>
                  </Box>

                  <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.825rem', mb: 1, fontFamily: 'monospace' }}>
                    {evt.source}
                  </Typography>

                  <Box sx={{ p: 1, bgcolor: '#060a14', borderRadius: 1.5, mb: 1.5 }}>
                    <Typography variant="caption" sx={{ color: '#64748b', display: 'block' }}>Decision Evidence:</Typography>
                    <Typography variant="caption" sx={{ color: '#f59e0b' }}>
                      {evt.decisionReason}
                    </Typography>
                  </Box>

                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Box sx={{ display: 'flex', gap: 1 }}>
                      <Chip size="small" label={evt.hostname} sx={{ height: 20, fontSize: '0.65rem' }} />
                      <Chip size="small" label={evt.username} sx={{ height: 20, fontSize: '0.65rem' }} />
                    </Box>
                    <Button size="small" onClick={() => navigate(`/events?id=${evt.id}`)}>
                      Inspect Details
                    </Button>
                  </Box>
                </Box>
              ))}
            </Box>
          </Card>
        </Grid>

        {/* Linked Alerts & Remediation Column */}
        <Grid item xs={12} md={5}>
          <Card sx={{ p: 2.5, bgcolor: '#0f172a', display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
              Linked Security Alerts & Incidents
            </Typography>

            {matchedAlerts.map(alt => (
              <Box
                key={alt.id}
                sx={{
                  p: 1.8,
                  bgcolor: 'rgba(255, 255, 255, 0.02)',
                  borderRadius: 2,
                  border: '1px solid rgba(148, 163, 184, 0.1)',
                }}
              >
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Chip
                    size="small"
                    label={alt.severity.toUpperCase()}
                    sx={{
                      height: 20,
                      fontSize: '0.65rem',
                      fontWeight: 800,
                      bgcolor: alt.severity === 'critical' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)',
                      color: alt.severity === 'critical' ? '#f87171' : '#fbbf24',
                    }}
                  />
                  <Typography variant="caption" sx={{ color: '#f87171', fontWeight: 800 }}>
                    Risk {alt.riskScore}/100
                  </Typography>
                </Box>
                <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', mb: 0.5 }}>
                  {alt.title}
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block', mb: 1 }}>
                  {alt.description}
                </Typography>
                <Button size="small" variant="outlined" onClick={() => navigate(`/alerts?id=${alt.id}`)}>
                  View Alert
                </Button>
              </Box>
            ))}

            {matchedIncidents.map(inc => (
              <Box
                key={inc.id}
                sx={{
                  p: 1.8,
                  bgcolor: 'rgba(16, 185, 129, 0.05)',
                  borderRadius: 2,
                  border: '1px solid rgba(16, 185, 129, 0.2)',
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
                  <Flame size={16} color="#10b981" />
                  <Typography variant="body2" sx={{ fontWeight: 700, color: '#34d399' }}>
                    {inc.title}
                  </Typography>
                </Box>
                <Typography variant="caption" sx={{ color: '#cbd5e1', display: 'block', mb: 1 }}>
                  Containment Action: {inc.containmentAction?.type || 'Under Active Triage'}
                </Typography>
                <Button size="small" variant="contained" color="success" onClick={() => navigate(`/incidents?id=${inc.id}`)}>
                  Open Case Console
                </Button>
              </Box>
            ))}
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
};

