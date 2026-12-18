import React, { useState } from 'react';
import {
  Box,
  Card,
  Typography,
  Grid,
  Chip,
  Button,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  LinearProgress,
  Alert,
} from '@mui/material';
import {
  BarChart3,
  TrendingUp,
  Shield,
  Laptop,
  User,
  AlertTriangle,
  Info,
  Calendar,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  LineChart,
  Line,
} from 'recharts';
import { useNavigate } from 'react-router-dom';

// Risk score distribution bins
const riskDistributionData = [
  { range: '0 - 20 (Low)', count: 42, color: '#10b981' },
  { range: '21 - 40 (Elevated)', count: 28, color: '#06b6d4' },
  { range: '41 - 60 (Medium)', count: 18, color: '#3b82f6' },
  { range: '61 - 80 (High)', count: 9, color: '#f59e0b' },
  { range: '81 - 100 (Critical)', count: 4, color: '#ef4444' },
];

const riskTimelineData = [
  { date: 'Oct 28', avgRisk: 28, peakRisk: 72 },
  { date: 'Oct 29', avgRisk: 34, peakRisk: 84 },
  { date: 'Oct 30', avgRisk: 30, peakRisk: 68 },
  { date: 'Oct 31', avgRisk: 42, peakRisk: 89 },
  { date: 'Nov 01', avgRisk: 38, peakRisk: 78 },
  { date: 'Nov 02', avgRisk: 48, peakRisk: 94 },
  { date: 'Nov 03', avgRisk: 45, peakRisk: 94 },
];

const highRiskUsers = [
  { name: 'Sarah Miller', email: 'sarah.miller@zplus.io', department: 'Core Crypto Engineering', score: 94, factor: 'Master RSA Private Key copy to unapproved Kingston USB' },
  { name: 'Alex Kumar', email: 'alex.kumar@zplus.io', department: 'Build Infrastructure', score: 92, factor: 'Proprietary agent source tarball upload to anonymous host' },
  { name: 'David Chen', email: 'david.chen@zplus.io', department: 'Finance & Payroll', score: 89, factor: '450 SSN and salary records write attempt to generic USB' },
  { name: 'Elena Rostova', email: 'elena.rostova@zplus.io', department: 'Executive Management', score: 84, factor: 'Acquisition strategy document sync to personal cloud' },
];

const highRiskEndpoints = [
  { hostname: 'SEC-WIN11-ENG-04', os: 'Windows 11 Enterprise', violations: 18, enforcement: 'Active & Verified', score: 94 },
  { hostname: 'DEV-SRV-BUILD-01', os: 'Windows Server 2022', violations: 12, enforcement: 'Active & Verified', score: 92 },
  { hostname: 'FIN-W10-PAYROLL-01', os: 'Windows 10 Pro', violations: 9, enforcement: 'Active & Verified', score: 89 },
  { hostname: 'EXEC-LAPTOP-W11', os: 'Windows 11 Pro', violations: 6, enforcement: 'Degraded', score: 84 },
];

export const AnalyticsPage: React.FC = () => {
  const navigate = useNavigate();
  const [timePeriod, setTimePeriod] = useState<'7d' | '30d' | '90d'>('7d');

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Risk Model Explainability Alert */}
      <Alert
        severity="info"
        variant="outlined"
        icon={<Info size={18} color="#60a5fa" />}
        sx={{
          bgcolor: 'rgba(59, 130, 246, 0.05)',
          borderColor: 'rgba(59, 130, 246, 0.2)',
          color: '#cbd5e1',
          borderRadius: 2,
        }}
      >
        <Typography variant="body2" sx={{ fontSize: '0.825rem' }}>
          <strong>Explainable Risk-Scoring Architecture:</strong> Risk scores are mathematical aggregates of observable indicators (Data Sensitivity Weight 40% + Channel Exposure 30% + Destination Risk 20% + Off-hours Anomaly 10%). Scores reflect operation exposure, not definitive proof of malicious intent.
        </Typography>
      </Alert>

      {/* Main Charts Row */}
      <Grid container spacing={3}>
        {/* Risk Score Distribution Across Fleet */}
        <Grid item xs={12} md={6}>
          <Card sx={{ p: 2.5, bgcolor: '#0f172a', height: '100%' }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Risk Score Distribution (Fleetwide)
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Histogram of risk scores for all inspected file events
                </Typography>
              </Box>
              <Chip size="small" label="101 Total Operations" sx={{ bgcolor: 'rgba(255, 255, 255, 0.05)' }} />
            </Box>
            <Box sx={{ height: 240, width: '100%' }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={riskDistributionData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.08)" />
                  <XAxis dataKey="range" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} />
                  <RechartsTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </Box>
          </Card>
        </Grid>

        {/* Risk Trend Over Time */}
        <Grid item xs={12} md={6}>
          <Card sx={{ p: 2.5, bgcolor: '#0f172a', height: '100%' }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Risk Score Trajectory (7 Days)
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Daily average risk score vs peak single event risk
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1 }}>
                {(['7d', '30d', '90d'] as const).map(p => (
                  <Button
                    key={p}
                    size="small"
                    variant={timePeriod === p ? 'contained' : 'outlined'}
                    onClick={() => setTimePeriod(p)}
                    sx={{ fontSize: '0.7rem', py: 0.3, px: 1, minWidth: 40 }}
                  >
                    {p.toUpperCase()}
                  </Button>
                ))}
              </Box>
            </Box>
            <Box sx={{ height: 240, width: '100%' }}>
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={riskTimelineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.08)" />
                  <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} domain={[0, 100]} />
                  <RechartsTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Line type="monotone" dataKey="peakRisk" name="Peak Event Risk" stroke="#ef4444" strokeWidth={2} dot={{ r: 4 }} />
                  <Line type="monotone" dataKey="avgRisk" name="Fleet Average Risk" stroke="#3b82f6" strokeWidth={2} dot={{ r: 4 }} />
                </LineChart>
              </ResponsiveContainer>
            </Box>
          </Card>
        </Grid>
      </Grid>

      {/* Leaderboards: Top High-Risk Users & Endpoints */}
      <Grid container spacing={3}>
        {/* High Risk Users */}
        <Grid item xs={12} md={6}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Elevated Risk Identities
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Users involved in high-severity or blocked transfers
                </Typography>
              </Box>
              <User size={18} color="#f59e0b" />
            </Box>
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>User</TableCell>
                    <TableCell>Department</TableCell>
                    <TableCell>Contributing Factor</TableCell>
                    <TableCell align="right">Score</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {highRiskUsers.map(u => (
                    <TableRow key={u.email} hover onClick={() => navigate(`/investigation?target=${u.email}`)} sx={{ cursor: 'pointer' }}>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                          {u.name}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b' }}>
                          {u.email}
                        </Typography>
                      </TableCell>
                      <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                        {u.department}
                      </TableCell>
                      <TableCell sx={{ color: '#cbd5e1', fontSize: '0.75rem', maxWidth: 180 }}>
                        {u.factor}
                      </TableCell>
                      <TableCell align="right">
                        <Typography variant="body2" sx={{ fontWeight: 800, color: u.score > 90 ? '#ef4444' : '#f59e0b' }}>
                          {u.score}
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Card>
        </Grid>

        {/* High Risk Endpoints */}
        <Grid item xs={12} md={6}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Elevated Risk Endpoints
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Workstations generating repeated DLP policy hits
                </Typography>
              </Box>
              <Laptop size={18} color="#3b82f6" />
            </Box>
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Hostname</TableCell>
                    <TableCell>Operating System</TableCell>
                    <TableCell>Enforcement</TableCell>
                    <TableCell align="right">Score</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {highRiskEndpoints.map(ep => (
                    <TableRow key={ep.hostname} hover onClick={() => navigate(`/endpoints?endpoint=${ep.hostname}`)} sx={{ cursor: 'pointer' }}>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                          {ep.hostname}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b' }}>
                          {ep.violations} violations logged
                        </Typography>
                      </TableCell>
                      <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                        {ep.os}
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={ep.enforcement}
                          sx={{
                            height: 20,
                            fontSize: '0.65rem',
                            bgcolor: ep.enforcement.includes('Verified') ? 'rgba(16, 185, 129, 0.15)' : 'rgba(245, 158, 11, 0.15)',
                            color: ep.enforcement.includes('Verified') ? '#34d399' : '#fbbf24',
                          }}
                        />
                      </TableCell>
                      <TableCell align="right">
                        <Typography variant="body2" sx={{ fontWeight: 800, color: ep.score > 90 ? '#ef4444' : '#f59e0b' }}>
                          {ep.score}
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
};

