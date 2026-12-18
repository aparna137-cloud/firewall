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
  TextField,
  InputAdornment,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
} from '@mui/material';
import {
  ScrollText,
  Search,
  CheckCircle2,
  XCircle,
  AlertOctagon,
  Clock,
  Shield,
  Download,
} from 'lucide-react';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { AuditRecord } from '../../types';

export const AuditLogsPage: React.FC = () => {
  const { refreshKey, notify } = useDlp();
  const [logs, setLogs] = useState<AuditRecord[]>([]);
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [selectedRecord, setSelectedRecord] = useState<AuditRecord | null>(null);

  useEffect(() => {
    apiService.getAuditLogs().then(setLogs);
  }, [refreshKey]);

  const filteredLogs = logs.filter(l => {
    const matchesSearch =
      l.actor.toLowerCase().includes(search.toLowerCase()) ||
      l.action.toLowerCase().includes(search.toLowerCase()) ||
      l.targetResource.toLowerCase().includes(search.toLowerCase());
    const matchesCat = categoryFilter === 'all' || l.category === categoryFilter;
    return matchesSearch && matchesCat;
  });

  const getOutcomeChip = (outcome: AuditRecord['outcome']) => {
    switch (outcome) {
      case 'SUCCESS':
        return <Chip size="small" icon={<CheckCircle2 size={12} />} label="SUCCESS" sx={{ height: 20, fontSize: '0.65rem', fontWeight: 800, bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399' }} />;
      case 'FAILED':
        return <Chip size="small" icon={<XCircle size={12} />} label="FAILED" sx={{ height: 20, fontSize: '0.65rem', fontWeight: 800, bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#f87171' }} />;
      case 'DENIED':
        return <Chip size="small" icon={<AlertOctagon size={12} />} label="DENIED" sx={{ height: 20, fontSize: '0.65rem', fontWeight: 800, bgcolor: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24' }} />;
    }
  };

  const handleExportAudit = () => {
    const jsonStr = JSON.stringify(logs, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ZPLUS_Audit_Log_Export_${Date.now()}.json`;
    a.click();
    notify('Immutable audit trail exported successfully');
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Control Bar */}
      <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flexGrow: 1, maxWidth: 600 }}>
            <TextField
              size="small"
              fullWidth
              placeholder="Search audit trail by actor, action, or resource..."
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
              value={categoryFilter}
              onChange={e => setCategoryFilter(e.target.value)}
              SelectProps={{ native: true }}
              sx={{ minWidth: 170, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
            >
              <option value="all">All Categories</option>
              <option value="POLICY">Policy Operations</option>
              <option value="ENDPOINT">Endpoint Fleet</option>
              <option value="ALERT">Alert Triage</option>
              <option value="INCIDENT">Incident Actions</option>
              <option value="USER">User & Identity</option>
              <option value="EXPORT">Data Exports</option>
            </TextField>
          </Box>

          <Button
            variant="outlined"
            size="small"
            startIcon={<Download size={15} />}
            onClick={handleExportAudit}
            sx={{ borderRadius: 2 }}
          >
            Export Immutable Audit Pack
          </Button>
        </Box>
      </Card>

      {/* Audit Trail Table */}
      <Card sx={{ bgcolor: '#0f172a' }}>
        <TableContainer>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Timestamp</TableCell>
                <TableCell>Actor & Origin IP</TableCell>
                <TableCell>Action Category</TableCell>
                <TableCell>Action Name</TableCell>
                <TableCell>Target Resource</TableCell>
                <TableCell>Outcome</TableCell>
                <TableCell align="right">Payload</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredLogs.map(l => (
                <TableRow key={l.id} hover onClick={() => setSelectedRecord(l)} sx={{ cursor: 'pointer' }}>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem', whiteSpace: 'nowrap' }}>
                    {new Date(l.timestamp).toLocaleString()}
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                      {l.actor}
                    </Typography>
                    <Typography variant="caption" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                      {l.actorIp}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Chip size="small" label={l.category} sx={{ height: 20, fontSize: '0.65rem', bgcolor: 'rgba(59, 130, 246, 0.1)', color: '#60a5fa' }} />
                  </TableCell>
                  <TableCell sx={{ color: '#cbd5e1', fontWeight: 600, fontSize: '0.8rem', fontFamily: 'monospace' }}>
                    {l.action}
                  </TableCell>
                  <TableCell sx={{ maxWidth: 260 }}>
                    <Typography variant="body2" sx={{ color: '#94a3b8', fontSize: '0.775rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {l.targetResource}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    {getOutcomeChip(l.outcome)}
                  </TableCell>
                  <TableCell align="right">
                    <Button size="small" onClick={() => setSelectedRecord(l)}>
                      Inspect Diff
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* Record Inspection Dialog */}
      <Dialog
        open={Boolean(selectedRecord)}
        onClose={() => setSelectedRecord(null)}
        maxWidth="sm"
        fullWidth
        PaperProps={{ sx: { bgcolor: '#0f172a', borderRadius: 2 } }}
      >
        {selectedRecord && (
          <>
            <DialogTitle sx={{ color: '#f8fafc', fontWeight: 700 }}>
              Audit Record: {selectedRecord.action}
            </DialogTitle>
            <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <Box sx={{ p: 2, bgcolor: '#090e1a', borderRadius: 2 }}>
                <Typography variant="caption" sx={{ color: '#64748b', display: 'block' }}>Target Resource:</Typography>
                <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', mb: 1 }}>
                  {selectedRecord.targetResource}
                </Typography>
                <Typography variant="caption" sx={{ color: '#64748b', display: 'block' }}>Actor Identity:</Typography>
                <Typography variant="body2" sx={{ color: '#cbd5e1' }}>
                  {selectedRecord.actor} from IP {selectedRecord.actorIp}
                </Typography>
              </Box>

              <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase' }}>
                Event Payload & Configuration Diff:
              </Typography>
              <Box sx={{ p: 2, bgcolor: '#060a14', borderRadius: 2, color: '#34d399', fontFamily: 'monospace', fontSize: '0.8rem', overflowX: 'auto' }}>
                <pre style={{ margin: 0 }}>{JSON.stringify(selectedRecord.details, null, 2)}</pre>
              </Box>
            </DialogContent>
            <DialogActions sx={{ p: 2 }}>
              <Button onClick={() => setSelectedRecord(null)}>Close</Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Box>
  );
};

