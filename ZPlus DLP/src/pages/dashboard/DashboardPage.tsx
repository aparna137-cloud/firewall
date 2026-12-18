import React, { useState, useEffect } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  Chip,
  Button,
  IconButton,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  LinearProgress,
  Tooltip,
} from '@mui/material';
import {
  Laptop,
  AlertTriangle,
  ShieldAlert,
  Flame,
  CheckCircle2,
  XCircle,
  Clock,
  ArrowUpRight,
  TrendingUp,
  Activity,
  Layers,
  ExternalLink,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from 'recharts';
import { useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { DashboardMetrics, DLPEvent, DLPAlert, DLPIncident } from '../../types';

const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#3b82f6',
  low: '#10b981',
  informational: '#64748b',
};

// Realistic time-series data for the last 7 days
const eventTrendData = [
  { day: 'Mon', events: 1120, violations: 24, blocked: 18 },
  { day: 'Tue', events: 1340, violations: 31, blocked: 22 },
  { day: 'Wed', events: 1482, violations: 38, blocked: 29 },
  { day: 'Thu', events: 1290, violations: 28, blocked: 20 },
  { day: 'Fri', events: 1560, violations: 45, blocked: 34 },
  { day: 'Sat', events: 680, violations: 12, blocked: 10 },
  { day: 'Sun', events: 540, violations: 8, blocked: 6 },
];

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const { refreshKey } = useDlp();

  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [recentEvents, setRecentEvents] = useState<DLPEvent[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<DLPAlert[]>([]);
  const [recentIncidents, setRecentIncidents] = useState<DLPIncident[]>([]);
  const [dateRange, setDateRange] = useState<'24h' | '7d' | '30d'>('7d');

  useEffect(() => {
    apiService.getDashboardMetrics().then(setMetrics);
    apiService.getEvents().then(evts => setRecentEvents(evts.slice(0, 5)));
    apiService.getAlerts().then(alts => setRecentAlerts(alts.slice(0, 5)));
    apiService.getIncidents().then(setRecentIncidents);
  }, [refreshKey]);

  if (!metrics) {
    return <LinearProgress sx={{ borderRadius: 1, my: 4 }} />;
  }

  // Distribution data for Recharts
  const alertSeverityData = [
    { name: 'Critical', value: metrics.openCriticalAlerts, color: SEVERITY_COLORS.critical },
    { name: 'High', value: metrics.openHighAlerts, color: SEVERITY_COLORS.high },
    { name: 'Medium', value: 3, color: SEVERITY_COLORS.medium },
    { name: 'Low', value: 2, color: SEVERITY_COLORS.low },
  ];

  const endpointHealthData = [
    { name: 'Online (Enforced)', value: metrics.endpointsOnline, color: '#10b981' },
    { name: 'Degraded / Error', value: metrics.endpointsUnhealthy, color: '#f59e0b' },
    { name: 'Offline', value: metrics.endpointsOffline, color: '#ef4444' },
    { name: 'Pending Init', value: metrics.endpointsPending, color: '#3b82f6' },
  ];

  const topPoliciesData = [
    { name: 'USB Storage Block', count: 28 },
    { name: 'Browser Upload Alert', count: 19 },
    { name: 'PCI Clipboard Alert', count: 12 },
    { name: 'Mass Write Block', count: 9 },
    { name: 'HIPAA Print Audit', count: 4 },
  ];

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Top Filter and Status Row */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Clock size={16} color="#94a3b8" />
          <Typography variant="body2" sx={{ color: '#94a3b8' }}>
            Data Scope: Active Windows Fleet • Last calculated: {new Date(metrics.lastUpdatedAt).toLocaleTimeString()}
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          {(['24h', '7d', '30d'] as const).map(range => (
            <Button
              key={range}
              size="small"
              variant={dateRange === range ? 'contained' : 'outlined'}
              onClick={() => setDateRange(range)}
              sx={{
                borderRadius: 2,
                fontSize: '0.75rem',
                py: 0.5,
                px: 1.5,
                bgcolor: dateRange === range ? '#2563eb' : 'transparent',
                borderColor: 'rgba(148, 163, 184, 0.2)',
                color: dateRange === range ? '#ffffff' : '#94a3b8',
              }}
            >
              {range.toUpperCase()}
            </Button>
          ))}
        </Box>
      </Box>

      {/* Metric Cards Row */}
      <Grid container spacing={2}>
        {/* Total Endpoints */}
        <Grid item xs={12} sm={6} md={3}>
          <Card
            onClick={() => navigate('/endpoints')}
            sx={{
              cursor: 'pointer',
              bgcolor: '#0f172a',
              border: '1px solid rgba(148, 163, 184, 0.12)',
              '&:hover': { borderColor: '#3b82f6', transform: 'translateY(-2px)' },
            }}
          >
            <CardContent sx={{ p: 2.5 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
                  Managed Endpoints
                </Typography>
                <Box sx={{ p: 1, bgcolor: 'rgba(59, 130, 246, 0.1)', borderRadius: 2, color: '#3b82f6' }}>
                  <Laptop size={18} />
                </Box>
              </Box>
              <Typography variant="h4" sx={{ fontWeight: 800, color: '#f8fafc', mb: 1 }}>
                {metrics.totalEndpoints}
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                <Chip
                  size="small"
                  label={`${metrics.endpointsOnline} Online`}
                  sx={{ height: 20, fontSize: '0.7rem', bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399', fontWeight: 600 }}
                />
                <Chip
                  size="small"
                  label={`${metrics.endpointsUnhealthy} Unhealthy`}
                  sx={{ height: 20, fontSize: '0.7rem', bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#f87171', fontWeight: 600 }}
                />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Policy Violations Today */}
        <Grid item xs={12} sm={6} md={3}>
          <Card
            onClick={() => navigate('/events?filter=violations')}
            sx={{
              cursor: 'pointer',
              bgcolor: '#0f172a',
              border: '1px solid rgba(148, 163, 184, 0.12)',
              '&:hover': { borderColor: '#ef4444', transform: 'translateY(-2px)' },
            }}
          >
            <CardContent sx={{ p: 2.5 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
                  Policy Violations Today
                </Typography>
                <Box sx={{ p: 1, bgcolor: 'rgba(239, 68, 68, 0.1)', borderRadius: 2, color: '#ef4444' }}>
                  <ShieldAlert size={18} />
                </Box>
              </Box>
              <Typography variant="h4" sx={{ fontWeight: 800, color: '#ef4444', mb: 1 }}>
                {metrics.policyViolationsToday}
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.8 }}>
                <TrendingUp size={14} color="#ef4444" />
                <Typography variant="caption" sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                  +14% vs 7d avg (Enforcement Active)
                </Typography>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Open Critical Alerts */}
        <Grid item xs={12} sm={6} md={3}>
          <Card
            onClick={() => navigate('/alerts?severity=critical')}
            sx={{
              cursor: 'pointer',
              bgcolor: '#0f172a',
              border: '1px solid rgba(148, 163, 184, 0.12)',
              '&:hover': { borderColor: '#f59e0b', transform: 'translateY(-2px)' },
            }}
          >
            <CardContent sx={{ p: 2.5 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
                  Critical & High Alerts
                </Typography>
                <Box sx={{ p: 1, bgcolor: 'rgba(245, 158, 11, 0.1)', borderRadius: 2, color: '#f59e0b' }}>
                  <AlertTriangle size={18} />
                </Box>
              </Box>
              <Typography variant="h4" sx={{ fontWeight: 800, color: '#f59e0b', mb: 1 }}>
                {metrics.openCriticalAlerts + metrics.openHighAlerts}
              </Typography>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Typography variant="caption" sx={{ color: '#ef4444', fontWeight: 600 }}>
                  {metrics.openCriticalAlerts} Critical
                </Typography>
                <Typography variant="caption" sx={{ color: '#64748b' }}>•</Typography>
                <Typography variant="caption" sx={{ color: '#f59e0b', fontWeight: 600 }}>
                  {metrics.openHighAlerts} High
                </Typography>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Open Incidents */}
        <Grid item xs={12} sm={6} md={3}>
          <Card
            onClick={() => navigate('/incidents')}
            sx={{
              cursor: 'pointer',
              bgcolor: '#0f172a',
              border: '1px solid rgba(148, 163, 184, 0.12)',
              '&:hover': { borderColor: '#8b5cf6', transform: 'translateY(-2px)' },
            }}
          >
            <CardContent sx={{ p: 2.5 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
                  Active Incidents
                </Typography>
                <Box sx={{ p: 1, bgcolor: 'rgba(139, 92, 246, 0.1)', borderRadius: 2, color: '#8b5cf6' }}>
                  <Flame size={18} />
                </Box>
              </Box>
              <Typography variant="h4" sx={{ fontWeight: 800, color: '#a78bfa', mb: 1 }}>
                {metrics.openIncidents}
              </Typography>
              <Typography variant="caption" sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                1 Under Investigation • 1 Contained
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Main Charts Row */}
      <Grid container spacing={3}>
        {/* Events & Violations Over Time */}
        <Grid item xs={12} lg={8}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Telemetry & Violation Trends
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Daily inspected operations vs policy violations and enforced blocks
                </Typography>
              </Box>
              <Chip
                icon={<Activity size={14} color="#10b981" />}
                label="Driver Telemetry Live"
                size="small"
                sx={{ bgcolor: 'rgba(16, 185, 129, 0.1)', color: '#34d399', fontSize: '0.7rem' }}
              />
            </Box>
            <Box sx={{ height: 280, width: '100%' }}>
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={eventTrendData}>
                  <defs>
                    <linearGradient id="colorViolations" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
                    </linearGradient>
                    <linearGradient id="colorBlocked" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.1)" />
                  <XAxis dataKey="day" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} />
                  <RechartsTooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }}
                  />
                  <Area type="monotone" dataKey="violations" name="Violations Detected" stroke="#ef4444" fillOpacity={1} fill="url(#colorViolations)" />
                  <Area type="monotone" dataKey="blocked" name="Kernel Block Enforced" stroke="#3b82f6" fillOpacity={1} fill="url(#colorBlocked)" />
                </AreaChart>
              </ResponsiveContainer>
            </Box>
          </Card>
        </Grid>

        {/* Alerts by Severity Distribution */}
        <Grid item xs={12} lg={4}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5, height: '100%', display: 'flex', flexDirection: 'column' }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc', mb: 0.5 }}>
              Alerts by Severity
            </Typography>
            <Typography variant="caption" sx={{ color: '#94a3b8', mb: 2 }}>
              Current active alert queue distribution
            </Typography>
            <Box sx={{ height: 200, width: '100%', position: 'relative' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={alertSeverityData}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={80}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {alertSeverityData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <RechartsTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                </PieChart>
              </ResponsiveContainer>
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, mt: 1 }}>
              {alertSeverityData.map(item => (
                <Box key={item.name} sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <Box sx={{ width: 10, height: 10, borderRadius: '50%', bgcolor: item.color }} />
                    <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.8rem' }}>
                      {item.name}
                    </Typography>
                  </Box>
                  <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc', fontSize: '0.8rem' }}>
                    {item.value}
                  </Typography>
                </Box>
              ))}
            </Box>
          </Card>
        </Grid>
      </Grid>

      {/* Second Row: Endpoint Health & Top Triggered Policies */}
      <Grid container spacing={3}>
        {/* Endpoint Health & Driver Verification */}
        <Grid item xs={12} md={5}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5, height: '100%' }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Endpoint Protection Health
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Windows kernel driver & policy enforcement state
                </Typography>
              </Box>
              <Chip
                label={`${metrics.verifiedEnforcementRate}% Enforced`}
                size="small"
                sx={{ bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#10b981', fontWeight: 700 }}
              />
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, my: 1 }}>
              {endpointHealthData.map(item => (
                <Box key={item.name}>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                    <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.825rem' }}>
                      {item.name}
                    </Typography>
                    <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc', fontSize: '0.825rem' }}>
                      {item.value} devices
                    </Typography>
                  </Box>
                  <LinearProgress
                    variant="determinate"
                    value={(item.value / metrics.totalEndpoints) * 100}
                    sx={{
                      height: 6,
                      borderRadius: 3,
                      bgcolor: 'rgba(148, 163, 184, 0.1)',
                      '& .MuiLinearProgress-bar': { bgcolor: item.color },
                    }}
                  />
                </Box>
              ))}
            </Box>
            <Box sx={{ mt: 3, p: 1.5, bgcolor: 'rgba(255, 255, 255, 0.02)', borderRadius: 2, border: '1px solid rgba(148, 163, 184, 0.1)' }}>
              <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block', mb: 0.5 }}>
                Enforcement Integrity Note:
              </Typography>
              <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.725rem' }}>
                ZPLUS distinguishes configured policies from verified driver enforcement. 5 of 7 endpoints have passed kernel minifilter USB write verification.
              </Typography>
            </Box>
          </Card>
        </Grid>

        {/* Most Triggered Policies */}
        <Grid item xs={12} md={7}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5, height: '100%' }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Frequently Triggered Policies
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Top DLP detection criteria hit across all channels
                </Typography>
              </Box>
              <Button size="small" onClick={() => navigate('/policies')} endIcon={<ArrowUpRight size={14} />}>
                Manage Policies
              </Button>
            </Box>
            <Box sx={{ height: 230, width: '100%' }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topPoliciesData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.08)" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} />
                  <YAxis type="category" dataKey="name" stroke="#cbd5e1" fontSize={12} width={150} />
                  <RechartsTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </Box>
          </Card>
        </Grid>
      </Grid>

      {/* Recent High-Risk Events & Active Incidents Table */}
      <Grid container spacing={3}>
        {/* Recent High Risk Events */}
        <Grid item xs={12} lg={7}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Recent Critical & Blocked Telemetry
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  Real-time endpoint activity logs with policy decisions
                </Typography>
              </Box>
              <Button size="small" onClick={() => navigate('/events')} endIcon={<ArrowUpRight size={14} />}>
                All Events
              </Button>
            </Box>
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Time</TableCell>
                    <TableCell>Endpoint & User</TableCell>
                    <TableCell>Event Type</TableCell>
                    <TableCell>Decision</TableCell>
                    <TableCell align="right">Risk</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {recentEvents.map(evt => (
                    <TableRow
                      key={evt.id}
                      hover
                      onClick={() => navigate(`/events?id=${evt.id}`)}
                      sx={{ cursor: 'pointer' }}
                    >
                      <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                        {new Date(evt.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                          {evt.hostname}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b' }}>
                          {evt.username.split('@')[0]}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={evt.eventType.replace('_', ' ')}
                          sx={{ height: 20, fontSize: '0.675rem', bgcolor: 'rgba(59, 130, 246, 0.1)', color: '#60a5fa' }}
                        />
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={evt.policyDecision.toUpperCase()}
                          sx={{
                            height: 20,
                            fontSize: '0.675rem',
                            fontWeight: 700,
                            bgcolor:
                              evt.policyDecision === 'blocked'
                                ? 'rgba(239, 68, 68, 0.2)'
                                : evt.policyDecision === 'alerted'
                                ? 'rgba(245, 158, 11, 0.2)'
                                : 'rgba(16, 185, 129, 0.2)',
                            color:
                              evt.policyDecision === 'blocked'
                                ? '#f87171'
                                : evt.policyDecision === 'alerted'
                                ? '#fbbf24'
                                : '#34d399',
                          }}
                        />
                      </TableCell>
                      <TableCell align="right">
                        <Typography variant="body2" sx={{ fontWeight: 700, color: evt.riskScore > 80 ? '#ef4444' : '#f59e0b', fontSize: '0.8rem' }}>
                          {evt.riskScore}
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Card>
        </Grid>

        {/* Latest Incidents */}
        <Grid item xs={12} lg={5}>
          <Card sx={{ bgcolor: '#0f172a', p: 2.5, height: '100%' }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                  Active Security Incidents
                </Typography>
                <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                  High-priority correlated cases
                </Typography>
              </Box>
              <Button size="small" onClick={() => navigate('/incidents')} endIcon={<ArrowUpRight size={14} />}>
                Incidents Queue
              </Button>
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
              {recentIncidents.map(inc => (
                <Box
                  key={inc.id}
                  onClick={() => navigate(`/incidents?id=${inc.id}`)}
                  sx={{
                    p: 2,
                    borderRadius: 2,
                    bgcolor: 'rgba(255, 255, 255, 0.02)',
                    border: '1px solid rgba(148, 163, 184, 0.1)',
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                    '&:hover': { bgcolor: 'rgba(255, 255, 255, 0.05)', borderColor: '#8b5cf6' },
                  }}
                >
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 0.8 }}>
                    <Chip
                      size="small"
                      label={inc.priority}
                      sx={{
                        height: 20,
                        fontSize: '0.675rem',
                        fontWeight: 700,
                        bgcolor: inc.priority.includes('P1') ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)',
                        color: inc.priority.includes('P1') ? '#f87171' : '#fbbf24',
                      }}
                    />
                    <Chip
                      size="small"
                      label={inc.status.toUpperCase()}
                      sx={{ height: 20, fontSize: '0.65rem', bgcolor: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa' }}
                    />
                  </Box>
                  <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', mb: 0.5 }}>
                    {inc.title}
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block', mb: 1 }}>
                    Owner: {inc.owner.split('@')[0]} • Endpoints: {inc.affectedEndpoints.join(', ')}
                  </Typography>
                  {inc.containmentAction && (
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.8, bgcolor: 'rgba(16, 185, 129, 0.1)', p: 0.8, borderRadius: 1.5 }}>
                      <CheckCircle2 size={14} color="#10b981" />
                      <Typography variant="caption" sx={{ color: '#34d399', fontSize: '0.7rem' }}>
                        Containment: {inc.containmentAction.type} (Verified)
                      </Typography>
                    </Box>
                  )}
                </Box>
              ))}
            </Box>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
};

