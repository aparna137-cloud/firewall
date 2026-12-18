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
  Drawer,
  Grid,
  Divider,
  LinearProgress,
  Tooltip,
  Alert,
} from '@mui/material';
import {
  Search,
  Laptop,
  Plus,
  RefreshCw,
  Trash2,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Cpu,
  HardDrive,
  Clock,
  Radio,
  Sliders,
  ExternalLink,
} from 'lucide-react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { useAuth } from '../../context/AuthContext';
import { Endpoint, EndpointStatus, EnforcementStatus, DLPEvent, DLPAlert } from '../../types';

export const EndpointsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { refreshKey, triggerRefresh, notify } = useDlp();
  const { canPerformAction } = useAuth();

  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [enforcementFilter, setEnforcementFilter] = useState<string>('all');

  // Selected endpoint for Drawer
  const [selectedEndpoint, setSelectedEndpoint] = useState<Endpoint | null>(null);
  const [endpointEvents, setEndpointEvents] = useState<DLPEvent[]>([]);
  const [endpointAlerts, setEndpointAlerts] = useState<DLPAlert[]>([]);

  // Dialogs
  const [registerOpen, setRegisterOpen] = useState(false);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [endpointToRevoke, setEndpointToRevoke] = useState<Endpoint | null>(null);

  // New endpoint form state
  const [newHostname, setNewHostname] = useState('');
  const [newAssignedUser, setNewAssignedUser] = useState('');
  const [newOs, setNewOs] = useState('Windows 11 Enterprise (23H2)');

  const fetchEndpoints = () => {
    setLoading(true);
    apiService.getEndpoints().then(data => {
      setEndpoints(data);
      setLoading(false);

      // Check query param
      const idParam = searchParams.get('id');
      if (idParam) {
        const found = data.find(e => e.id === idParam);
        if (found) {
          handleOpenDetails(found);
        }
      }
    });
  };

  useEffect(() => {
    fetchEndpoints();
  }, [refreshKey, searchParams]);

  const handleOpenDetails = (ep: Endpoint) => {
    setSelectedEndpoint(ep);
    apiService.getEvents().then(evts => {
      setEndpointEvents(evts.filter(e => e.endpointId === ep.id));
    });
    apiService.getAlerts().then(alts => {
      setEndpointAlerts(alts.filter(a => a.endpointId === ep.id));
    });
  };

  const handleRegister = async () => {
    if (!newHostname.trim()) return;
    try {
      const created = await apiService.registerEndpoint({
        hostname: newHostname,
        assignedUser: newAssignedUser || 'unassigned@zplus.io',
        os: newOs,
      });
      notify(`Endpoint ${created.hostname} registered successfully`);
      setRegisterOpen(false);
      setNewHostname('');
      setNewAssignedUser('');
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleConfirmRevoke = async () => {
    if (!endpointToRevoke) return;
    try {
      await apiService.revokeEndpoint(endpointToRevoke.id);
      notify(`Endpoint ${endpointToRevoke.hostname} revoked and removed from fleet`, 'warning');
      setRevokeOpen(false);
      setEndpointToRevoke(null);
      if (selectedEndpoint?.id === endpointToRevoke.id) setSelectedEndpoint(null);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleSyncPolicies = async (ep: Endpoint) => {
    try {
      const updated = await apiService.pushPolicySyncToEndpoint(ep.id);
      setSelectedEndpoint(updated);
      notify(`Policy bundle v4.8.1 successfully synchronized with ${ep.hostname}`);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const filteredEndpoints = endpoints.filter(ep => {
    const matchesSearch =
      ep.hostname.toLowerCase().includes(search.toLowerCase()) ||
      ep.assignedUser.toLowerCase().includes(search.toLowerCase()) ||
      ep.deviceId.toLowerCase().includes(search.toLowerCase());
    const matchesStatus = statusFilter === 'all' || ep.status === statusFilter;
    const matchesEnforce = enforcementFilter === 'all' || ep.enforcementStatus === enforcementFilter;
    return matchesSearch && matchesStatus && matchesEnforce;
  });

  const getStatusChip = (status: EndpointStatus) => {
    switch (status) {
      case 'online':
        return <Chip size="small" icon={<CheckCircle2 size={12} />} label="Online" sx={{ bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399', fontWeight: 600 }} />;
      case 'offline':
        return <Chip size="small" icon={<XCircle size={12} />} label="Offline" sx={{ bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#f87171', fontWeight: 600 }} />;
      case 'unhealthy':
        return <Chip size="small" icon={<AlertTriangle size={12} />} label="Unhealthy" sx={{ bgcolor: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24', fontWeight: 600 }} />;
      case 'pending':
        return <Chip size="small" icon={<Radio size={12} />} label="Pending" sx={{ bgcolor: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa', fontWeight: 600 }} />;
    }
  };

  const getEnforcementChip = (status: EnforcementStatus) => {
    switch (status) {
      case 'active':
        return <Chip size="small" label="Active & Verified" sx={{ bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#10b981', fontWeight: 700 }} />;
      case 'degraded':
        return <Chip size="small" label="Degraded / Warning" sx={{ bgcolor: 'rgba(245, 158, 11, 0.15)', color: '#f59e0b', fontWeight: 700 }} />;
      case 'inactive':
        return <Chip size="small" label="Inactive" sx={{ bgcolor: 'rgba(239, 68, 68, 0.15)', color: '#ef4444', fontWeight: 700 }} />;
      case 'unknown':
        return <Chip size="small" label="Unknown / Offline" sx={{ bgcolor: 'rgba(148, 163, 184, 0.15)', color: '#94a3b8', fontWeight: 700 }} />;
    }
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Top Banner Alert on Verification */}
      <Alert
        severity="info"
        variant="outlined"
        icon={<CheckCircle2 size={18} color="#60a5fa" />}
        sx={{
          bgcolor: 'rgba(59, 130, 246, 0.05)',
          borderColor: 'rgba(59, 130, 246, 0.2)',
          color: '#cbd5e1',
          borderRadius: 2,
        }}
      >
        <Typography variant="body2" sx={{ fontSize: '0.825rem' }}>
          <strong>Enforcement Guarantee:</strong> ZPLUS DLP does not classify an endpoint as protected merely because the agent service is running. Protection status is calculated by validating kernel mini-filter driver hooks, removable USB write blocking, and timestamped policy check-ins.
        </Typography>
      </Alert>

      {/* Controls Bar */}
      <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flexGrow: 1, maxWidth: 650 }}>
            <TextField
              size="small"
              fullWidth
              placeholder="Filter by Hostname, Device ID, or Assigned User..."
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
            {/* Status Filter */}
            <TextField
              select
              size="small"
              value={statusFilter}
              onChange={e => setStatusFilter(e.target.value)}
              SelectProps={{ native: true }}
              sx={{ minWidth: 140, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
            >
              <option value="all">All Agent Status</option>
              <option value="online">Online</option>
              <option value="offline">Offline</option>
              <option value="unhealthy">Unhealthy</option>
              <option value="pending">Pending</option>
            </TextField>

            {/* Enforcement Filter */}
            <TextField
              select
              size="small"
              value={enforcementFilter}
              onChange={e => setEnforcementFilter(e.target.value)}
              SelectProps={{ native: true }}
              sx={{ minWidth: 160, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
            >
              <option value="all">All Enforcement</option>
              <option value="active">Active & Verified</option>
              <option value="degraded">Degraded</option>
              <option value="inactive">Inactive</option>
              <option value="unknown">Unknown</option>
            </TextField>
          </Box>

          <Box sx={{ display: 'flex', gap: 1.5 }}>
            <Button
              variant="outlined"
              size="small"
              startIcon={<RefreshCw size={15} />}
              onClick={() => { triggerRefresh(); notify('Endpoint heartbeat refreshed'); }}
              sx={{ borderRadius: 2 }}
            >
              Refresh Fleet
            </Button>
            {canPerformAction('endpoint:write') && (
              <Button
                variant="contained"
                size="small"
                startIcon={<Plus size={16} />}
                onClick={() => setRegisterOpen(true)}
                sx={{ borderRadius: 2 }}
              >
                Enroll New Agent
              </Button>
            )}
          </Box>
        </Box>
      </Card>

      {/* Endpoints Table */}
      <Card sx={{ bgcolor: '#0f172a' }}>
        <TableContainer>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Hostname & Device ID</TableCell>
                <TableCell>Assigned User</TableCell>
                <TableCell>Operating System</TableCell>
                <TableCell>Agent Version</TableCell>
                <TableCell>Connectivity</TableCell>
                <TableCell>Enforcement Status</TableCell>
                <TableCell>Last Verified</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredEndpoints.map(ep => (
                <TableRow
                  key={ep.id}
                  hover
                  selected={selectedEndpoint?.id === ep.id}
                  onClick={() => handleOpenDetails(ep)}
                  sx={{ cursor: 'pointer' }}
                >
                  <TableCell>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                      <Box sx={{ p: 1, bgcolor: 'rgba(59, 130, 246, 0.1)', borderRadius: 2, color: '#3b82f6' }}>
                        <Laptop size={18} />
                      </Box>
                      <Box>
                        <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                          {ep.hostname}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                          {ep.deviceId}
                        </Typography>
                      </Box>
                    </Box>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ color: '#cbd5e1' }}>
                      {ep.assignedUser}
                    </Typography>
                    <Typography variant="caption" sx={{ color: '#64748b' }}>
                      IP: {ep.ipAddress}
                    </Typography>
                  </TableCell>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.8rem' }}>
                    {ep.os}
                  </TableCell>
                  <TableCell>
                    <Chip size="small" label={`v${ep.agentVersion}`} sx={{ height: 20, fontSize: '0.7rem', bgcolor: 'rgba(255, 255, 255, 0.05)' }} />
                  </TableCell>
                  <TableCell>
                    {getStatusChip(ep.status)}
                    <Typography variant="caption" sx={{ display: 'block', color: '#64748b', mt: 0.3 }}>
                      {new Date(ep.lastCheckIn).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    {getEnforcementChip(ep.enforcementStatus)}
                  </TableCell>
                  <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                    {ep.enforcementVerifiedAt.includes('T') ? new Date(ep.enforcementVerifiedAt).toLocaleTimeString() : ep.enforcementVerifiedAt}
                  </TableCell>
                  <TableCell align="right" onClick={e => e.stopPropagation()}>
                    <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 0.5 }}>
                      <Tooltip title="View Detailed Telemetry">
                        <Button size="small" onClick={() => handleOpenDetails(ep)} sx={{ minWidth: 32, p: 0.8 }}>
                          Details
                        </Button>
                      </Tooltip>
                      {canPerformAction('endpoint:revoke') && (
                        <Tooltip title="Revoke Agent Certificate">
                          <IconButton
                            size="small"
                            onClick={() => { setEndpointToRevoke(ep); setRevokeOpen(true); }}
                            sx={{ color: '#64748b', '&:hover': { color: '#ef4444' } }}
                          >
                            <Trash2 size={16} />
                          </IconButton>
                        </Tooltip>
                      )}
                    </Box>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      {/* Endpoint Details Drawer */}
      <Drawer
        anchor="right"
        open={Boolean(selectedEndpoint)}
        onClose={() => setSelectedEndpoint(null)}
        PaperProps={{
          sx: {
            width: { xs: '100%', sm: 540 },
            bgcolor: '#090e1a',
            borderLeft: '1px solid rgba(148, 163, 184, 0.15)',
            p: 3,
            overflowY: 'auto',
          },
        }}
      >
        {selectedEndpoint && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
            {/* Header */}
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 0.5 }}>
                  <Typography variant="h5" sx={{ fontWeight: 800, color: '#f8fafc' }}>
                    {selectedEndpoint.hostname}
                  </Typography>
                  {getStatusChip(selectedEndpoint.status)}
                </Box>
                <Typography variant="body2" sx={{ color: '#64748b', fontFamily: 'monospace' }}>
                  {selectedEndpoint.deviceId} • MAC: {selectedEndpoint.macAddress}
                </Typography>
              </Box>
              <IconButton size="small" onClick={() => setSelectedEndpoint(null)} sx={{ color: '#64748b' }}>
                <XCircle size={20} />
              </IconButton>
            </Box>

            <Divider sx={{ borderColor: 'rgba(148, 163, 184, 0.1)' }} />

            {/* Quick Actions */}
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button
                variant="contained"
                size="small"
                startIcon={<RefreshCw size={14} />}
                onClick={() => handleSyncPolicies(selectedEndpoint)}
                sx={{ borderRadius: 2, flex: 1 }}
              >
                Push Policy Sync
              </Button>
              <Button
                variant="outlined"
                size="small"
                onClick={() => navigate(`/events?endpoint=${selectedEndpoint.hostname}`)}
                sx={{ borderRadius: 2 }}
              >
                Inspect Events
              </Button>
            </Box>

            {/* Device-Control Enforcement Box */}
            <Card sx={{ p: 2, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.15)' }}>
              <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 1, display: 'block' }}>
                Enforcement & Driver Verification
              </Typography>
              <Grid container spacing={2}>
                <Grid item xs={6}>
                  <Typography variant="caption" sx={{ color: '#64748b' }}>Status</Typography>
                  <Box sx={{ mt: 0.5 }}>{getEnforcementChip(selectedEndpoint.enforcementStatus)}</Box>
                </Grid>
                <Grid item xs={6}>
                  <Typography variant="caption" sx={{ color: '#64748b' }}>USB Device Control</Typography>
                  <Typography variant="body2" sx={{ fontWeight: 600, color: selectedEndpoint.usbDeviceControlEnforced ? '#10b981' : '#ef4444', mt: 0.5 }}>
                    {selectedEndpoint.usbDeviceControlEnforced ? 'Hardware Lock Enabled' : 'Disabled / Bypassed'}
                  </Typography>
                </Grid>
                <Grid item xs={6}>
                  <Typography variant="caption" sx={{ color: '#64748b' }}>Kernel Filter Driver</Typography>
                  <Typography variant="body2" sx={{ fontWeight: 600, color: selectedEndpoint.diagnostics.kernelDriverLoaded ? '#10b981' : '#f59e0b', mt: 0.5 }}>
                    {selectedEndpoint.diagnostics.kernelDriverLoaded ? 'Loaded (FLTMGR Hooked)' : 'Driver Missing / Unhooked'}
                  </Typography>
                </Grid>
                <Grid item xs={6}>
                  <Typography variant="caption" sx={{ color: '#64748b' }}>Tamper Protection</Typography>
                  <Typography variant="body2" sx={{ fontWeight: 600, color: selectedEndpoint.diagnostics.tamperProtection ? '#10b981' : '#ef4444', mt: 0.5 }}>
                    {selectedEndpoint.diagnostics.tamperProtection ? 'Service Locked' : 'Vulnerable'}
                  </Typography>
                </Grid>
              </Grid>
              {selectedEndpoint.diagnostics.lastError && (
                <Box sx={{ mt: 1.5, p: 1, bgcolor: 'rgba(239, 68, 68, 0.1)', borderRadius: 1.5, border: '1px solid rgba(239, 68, 68, 0.2)' }}>
                  <Typography variant="caption" sx={{ color: '#f87171', fontWeight: 600, display: 'block' }}>
                    Agent Diagnostic Alert:
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#fca5a5' }}>
                    {selectedEndpoint.diagnostics.lastError}
                  </Typography>
                </Box>
              )}
            </Card>

            {/* Hardware & Live Resource Utilization */}
            <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
              <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 1.5, display: 'block' }}>
                Hardware & Resource Utilization
              </Typography>
              <Grid container spacing={2}>
                <Grid item xs={4}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 0.5 }}>
                    <Cpu size={14} color="#60a5fa" />
                    <Typography variant="caption" sx={{ color: '#94a3b8' }}>Agent CPU</Typography>
                  </Box>
                  <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                    {selectedEndpoint.healthMetrics.cpuUsage}%
                  </Typography>
                </Grid>
                <Grid item xs={4}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 0.5 }}>
                    <Radio size={14} color="#34d399" />
                    <Typography variant="caption" sx={{ color: '#94a3b8' }}>Memory</Typography>
                  </Box>
                  <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                    {selectedEndpoint.healthMetrics.memoryUsage}%
                  </Typography>
                </Grid>
                <Grid item xs={4}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 0.5 }}>
                    <Clock size={14} color="#a78bfa" />
                    <Typography variant="caption" sx={{ color: '#94a3b8' }}>Uptime</Typography>
                  </Box>
                  <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                    {selectedEndpoint.healthMetrics.agentUptime}
                  </Typography>
                </Grid>
              </Grid>
            </Card>

            {/* Applicable Policies */}
            <Box>
              <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 1, display: 'block' }}>
                Policy Synchronization State
              </Typography>
              <Box sx={{ p: 1.5, bgcolor: 'rgba(255, 255, 255, 0.02)', borderRadius: 2, border: '1px solid rgba(148, 163, 184, 0.1)' }}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                  <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.8rem' }}>
                    Applied Policy Version:
                  </Typography>
                  <Typography variant="body2" sx={{ fontWeight: 700, color: '#60a5fa', fontSize: '0.8rem' }}>
                    {selectedEndpoint.policySyncVersion}
                  </Typography>
                </Box>
                <Typography variant="caption" sx={{ color: '#64748b' }}>
                  {selectedEndpoint.diagnostics.lastSyncStatus}
                </Typography>
              </Box>
            </Box>

            {/* Recent Endpoint Telemetry */}
            <Box>
              <Typography variant="caption" sx={{ color: '#94a3b8', fontWeight: 700, textTransform: 'uppercase', mb: 1, display: 'block' }}>
                Recent Endpoint Telemetry ({endpointEvents.length})
              </Typography>
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                {endpointEvents.slice(0, 3).map(evt => (
                  <Box
                    key={evt.id}
                    onClick={() => navigate(`/events?id=${evt.id}`)}
                    sx={{
                      p: 1.2,
                      bgcolor: 'rgba(255, 255, 255, 0.02)',
                      borderRadius: 1.5,
                      border: '1px solid rgba(148, 163, 184, 0.08)',
                      cursor: 'pointer',
                      '&:hover': { bgcolor: 'rgba(255, 255, 255, 0.05)' },
                    }}
                  >
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                      <Typography variant="caption" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                        {evt.eventType}
                      </Typography>
                      <Chip
                        size="small"
                        label={evt.policyDecision.toUpperCase()}
                        sx={{
                          height: 18,
                          fontSize: '0.625rem',
                          bgcolor: evt.policyDecision === 'blocked' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(16, 185, 129, 0.2)',
                          color: evt.policyDecision === 'blocked' ? '#f87171' : '#34d399',
                        }}
                      />
                    </Box>
                    <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block', wordBreak: 'break-all' }}>
                      {evt.source}
                    </Typography>
                  </Box>
                ))}
              </Box>
            </Box>
          </Box>
        )}
      </Drawer>

      {/* Register Endpoint Modal */}
      <Dialog
        open={registerOpen}
        onClose={() => setRegisterOpen(false)}
        maxWidth="sm"
        fullWidth
        PaperProps={{ sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', borderRadius: 3 } }}
      >
        <DialogTitle sx={{ color: '#f8fafc', fontWeight: 700 }}>
          Enroll New Windows Endpoint Agent
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          <Typography variant="body2" sx={{ color: '#94a3b8' }}>
            Provide the workstation details to generate an agent registration token and initiate secure fleet enrollment.
          </Typography>
          <TextField
            label="Workstation Hostname"
            fullWidth
            required
            placeholder="e.g. FIN-W11-EXEC-02"
            value={newHostname}
            onChange={e => setNewHostname(e.target.value)}
          />
          <TextField
            label="Assigned Employee Email"
            fullWidth
            placeholder="e.g. employee@zplus.io"
            value={newAssignedUser}
            onChange={e => setNewAssignedUser(e.target.value)}
          />
          <TextField
            select
            label="Operating System"
            fullWidth
            value={newOs}
            onChange={e => setNewOs(e.target.value)}
            SelectProps={{ native: true }}
          >
            <option value="Windows 11 Enterprise (23H2)">Windows 11 Enterprise (23H2)</option>
            <option value="Windows 11 Pro (23H2)">Windows 11 Pro (23H2)</option>
            <option value="Windows 10 Enterprise (22H2)">Windows 10 Enterprise (22H2)</option>
            <option value="Windows Server 2022 Datacenter">Windows Server 2022 Datacenter</option>
          </TextField>
        </DialogContent>
        <DialogActions sx={{ p: 2.5, borderTop: '1px solid rgba(148, 163, 184, 0.1)' }}>
          <Button onClick={() => setRegisterOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={handleRegister}>Enroll Endpoint</Button>
        </DialogActions>
      </Dialog>

      {/* Revoke Confirmation Dialog */}
      <Dialog
        open={revokeOpen}
        onClose={() => setRevokeOpen(false)}
        maxWidth="xs"
        fullWidth
        PaperProps={{ sx: { bgcolor: '#0f172a', border: '1px solid rgba(239, 68, 68, 0.3)', borderRadius: 3 } }}
      >
        <DialogTitle sx={{ color: '#ef4444', fontWeight: 700, display: 'flex', alignItems: 'center', gap: 1 }}>
          <AlertTriangle size={20} /> Revoke Endpoint Certificate
        </DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: '#cbd5e1' }}>
            Are you sure you want to revoke <strong>{endpointToRevoke?.hostname}</strong> ({endpointToRevoke?.deviceId})?
          </Typography>
          <Typography variant="caption" sx={{ color: '#94a3b8', mt: 1, display: 'block' }}>
            This will immediately invalidate the local agent certificate, disconnect kernel driver sync, and remove the endpoint from active protection.
          </Typography>
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setRevokeOpen(false)}>Cancel</Button>
          <Button variant="contained" color="error" onClick={handleConfirmRevoke}>
            Confirm Revocation
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

