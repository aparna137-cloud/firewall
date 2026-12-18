import React, { useState } from 'react';
import {
  Box,
  Card,
  Typography,
  Grid,
  Button,
  Chip,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Divider,
} from '@mui/material';
import {
  FileSpreadsheet,
  Download,
  Printer,
  Calendar,
  Building2,
  CheckCircle2,
  Shield,
  Laptop,
  AlertTriangle,
  Flame,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useDlp } from '../../context/DlpContext';

interface ReportTemplate {
  id: string;
  title: string;
  description: string;
  category: string;
  icon: React.ReactNode;
  recordsCount: number;
}

const REPORT_TEMPLATES: ReportTemplate[] = [
  {
    id: 'rep-01',
    title: 'DLP Policy Violations & Blocked Removable Media',
    description: 'Detailed log of all file write events intercepted by kernel drivers, including file hashes and matched pattern evidence.',
    category: 'Enforcement Telemetry',
    icon: <Shield size={18} color="#ef4444" />,
    recordsCount: 38,
  },
  {
    id: 'rep-02',
    title: 'Endpoint Agent Health & Verification Coverage',
    description: 'Comprehensive inventory of Windows workstations, agent heartbeat timestamps, and USB driver lock verification states.',
    category: 'Fleet Operations',
    icon: <Laptop size={18} color="#3b82f6" />,
    recordsCount: 7,
  },
  {
    id: 'rep-03',
    title: 'Security Alerts by Severity & Resolution Status',
    description: 'Triage audit of all alerts generated, response times, assigned SOC analysts, and closure justifications.',
    category: 'SOC Performance',
    icon: <AlertTriangle size={18} color="#f59e0b" />,
    recordsCount: 14,
  },
  {
    id: 'rep-04',
    title: 'Executive Incident Summary & Containment Forensics',
    description: 'Executive briefing on active and resolved incidents, affected user identities, and verified containment timestamps.',
    category: 'Executive Compliance',
    icon: <Flame size={18} color="#8b5cf6" />,
    recordsCount: 2,
  },
];

// Sample preview rows
const sampleViolationRows = [
  { time: '13:41:02', user: 'sarah.miller@zplus.io', host: 'SEC-WIN11-ENG-04', channel: 'Removable USB', rule: 'RULE-USB-BLCK-01-PEM', status: 'BLOCKED (Kernel)' },
  { time: '13:20:15', user: 'david.chen@zplus.io', host: 'FIN-W10-PAYROLL-01', channel: 'Removable USB', rule: 'RULE-USB-BLCK-01-SSN', status: 'BLOCKED (Kernel)' },
  { time: '12:40:44', user: 'alex.kumar@zplus.io', host: 'DEV-SRV-BUILD-01', channel: 'Browser Upload', rule: 'RULE-WEB-UPL-SRC-02', status: 'ALERTED' },
  { time: '11:55:10', user: 'david.chen@zplus.io', host: 'FIN-W10-PAYROLL-01', channel: 'Clipboard', rule: 'RULE-CLIP-PCI-01', status: 'ALERTED' },
];

export const ReportsPage: React.FC = () => {
  const { currentOrg, canPerformAction } = useAuth();
  const { notify } = useDlp();

  const [selectedTemplate, setSelectedTemplate] = useState<ReportTemplate>(REPORT_TEMPLATES[0]);
  const [dateRange, setDateRange] = useState('Last 7 Days');

  const handleExportCsv = () => {
    if (!canPerformAction('reports:export')) {
      notify('You do not have permission to export compliance reports', 'error');
      return;
    }

    const headers = 'Timestamp,User,Hostname,Channel,RuleMatched,EnforcementStatus\n';
    const rows = sampleViolationRows.map(r => `${r.time},${r.user},${r.host},${r.channel},${r.rule},${r.status}`).join('\n');
    const blob = new Blob([headers + rows], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ZPLUS_${selectedTemplate.id}_${Date.now()}.csv`;
    a.click();
    notify(`Report "${selectedTemplate.title}" exported as CSV`);
  };

  const handlePrintPdf = () => {
    window.print();
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Template Selector Grid */}
      <Grid container spacing={2}>
        {REPORT_TEMPLATES.map(tpl => (
          <Grid item xs={12} sm={6} md={3} key={tpl.id}>
            <Card
              onClick={() => setSelectedTemplate(tpl)}
              sx={{
                p: 2,
                bgcolor: selectedTemplate.id === tpl.id ? 'rgba(59, 130, 246, 0.12)' : '#0f172a',
                border: '1px solid ' + (selectedTemplate.id === tpl.id ? '#3b82f6' : 'rgba(148, 163, 184, 0.12)'),
                cursor: 'pointer',
                transition: 'all 0.15s ease',
                '&:hover': { bgcolor: 'rgba(59, 130, 246, 0.08)' },
              }}
            >
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
                <Box sx={{ p: 0.8, bgcolor: 'rgba(255, 255, 255, 0.05)', borderRadius: 1.5 }}>
                  {tpl.icon}
                </Box>
                <Chip size="small" label={`${tpl.recordsCount} records`} sx={{ height: 18, fontSize: '0.65rem' }} />
              </Box>
              <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc', mb: 0.5 }}>
                {tpl.title}
              </Typography>
              <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block', fontSize: '0.725rem' }}>
                {tpl.category}
              </Typography>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* Report Preview & Export Actions Panel */}
      <Card sx={{ p: 3, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2, mb: 3 }}>
          <Box>
            <Typography variant="h6" sx={{ fontWeight: 800, color: '#f8fafc' }}>
              {selectedTemplate.title}
            </Typography>
            <Typography variant="body2" sx={{ color: '#94a3b8' }}>
              Scope: {currentOrg} • Date Range: {dateRange} • Generated: {new Date().toLocaleString()}
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', gap: 1.5 }}>
            <Button
              variant="outlined"
              startIcon={<Printer size={16} />}
              onClick={handlePrintPdf}
              sx={{ borderRadius: 2 }}
            >
              Print / Save PDF
            </Button>
            <Button
              variant="contained"
              startIcon={<Download size={16} />}
              onClick={handleExportCsv}
              sx={{ borderRadius: 2 }}
            >
              Export CSV
            </Button>
          </Box>
        </Box>

        {/* Live Report Preview Table */}
        <Typography variant="caption" sx={{ color: '#64748b', fontWeight: 700, textTransform: 'uppercase', mb: 1, display: 'block' }}>
          Interactive On-Screen Report Preview
        </Typography>
        <TableContainer sx={{ border: '1px solid rgba(148, 163, 184, 0.1)', borderRadius: 2 }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Time</TableCell>
                <TableCell>User</TableCell>
                <TableCell>Workstation</TableCell>
                <TableCell>Channel</TableCell>
                <TableCell>Rule Matched</TableCell>
                <TableCell>Verification Result</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {sampleViolationRows.map((r, i) => (
                <TableRow key={i}>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>{r.time}</TableCell>
                  <TableCell sx={{ color: '#f8fafc', fontWeight: 600, fontSize: '0.8rem' }}>{r.user}</TableCell>
                  <TableCell sx={{ color: '#cbd5e1', fontSize: '0.8rem' }}>{r.host}</TableCell>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.8rem' }}>{r.channel}</TableCell>
                  <TableCell sx={{ color: '#60a5fa', fontFamily: 'monospace', fontSize: '0.75rem' }}>{r.rule}</TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={r.status}
                      sx={{
                        height: 20,
                        fontSize: '0.675rem',
                        fontWeight: 800,
                        bgcolor: r.status.includes('BLOCKED') ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)',
                        color: r.status.includes('BLOCKED') ? '#f87171' : '#fbbf24',
                      }}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Box>
  );
};

