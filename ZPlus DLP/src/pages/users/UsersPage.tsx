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
  Tabs,
  Tab,
  Switch,
  Tooltip,
} from '@mui/material';
import {
  Users,
  Search,
  UserPlus,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  Key,
  Shield,
  Building2,
} from 'lucide-react';
import { apiService } from '../../services/api-client';
import { useAuth } from '../../context/AuthContext';
import { useDlp } from '../../context/DlpContext';
import { UserAccount, UserRole } from '../../types';

const ROLES_INFO: { role: UserRole; title: string; desc: string }[] = [
  { role: 'platform_admin', title: 'Platform Administrator', desc: 'Full root administrative access across all tenant organizations and system settings.' },
  { role: 'org_admin', title: 'Organization Administrator', desc: 'Manages policies, users, endpoints, and reports within the assigned organization tenant.' },
  { role: 'soc_analyst', title: 'Security Admin / SOC Analyst', desc: 'Triage security alerts, inspect events, author DLP policies, and run investigations.' },
  { role: 'incident_responder', title: 'Incident Responder', desc: 'Lead investigations, record verified endpoint containment actions, and close cases.' },
  { role: 'auditor', title: 'Read-Only Auditor', desc: 'Read-only access to audit logs, policies, endpoint telemetry, and compliance exports.' },
  { role: 'report_viewer', title: 'Manager / Report Viewer', desc: 'Executive dashboard view and compliance report generation.' },
];

export const UsersPage: React.FC = () => {
  const { currentUser, canPerformAction } = useAuth();
  const { refreshKey, triggerRefresh, notify } = useDlp();

  const [users, setUsers] = useState<UserAccount[]>([]);
  const [activeTab, setActiveTab] = useState(0);
  const [search, setSearch] = useState('');

  // Invite Dialog
  const [inviteOpen, setInviteOpen] = useState(false);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<UserRole>('soc_analyst');

  useEffect(() => {
    apiService.getUsers().then(setUsers);
  }, [refreshKey]);

  const handleInvite = async () => {
    if (!name.trim() || !email.trim()) return;
    try {
      await apiService.inviteUser({ name, email, role });
      notify(`Invitation sent to ${email} as ${role.replace('_', ' ').toUpperCase()}`);
      setInviteOpen(false);
      setName('');
      setEmail('');
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleToggleStatus = async (user: UserAccount) => {
    try {
      await apiService.toggleUserStatus(user.id);
      notify(`User ${user.name} status updated`);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const filteredUsers = users.filter(u =>
    u.name.toLowerCase().includes(search.toLowerCase()) ||
    u.email.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Tab Switcher */}
      <Box sx={{ borderBottom: '1px solid rgba(148, 163, 184, 0.12)' }}>
        <Tabs value={activeTab} onChange={(_, val) => setActiveTab(val)}>
          <Tab label="User Accounts & Directory" sx={{ textTransform: 'none', fontWeight: 600 }} />
          <Tab label="Role-Based Access Control (RBAC) Matrix" sx={{ textTransform: 'none', fontWeight: 600 }} />
        </Tabs>
      </Box>

      {/* Tab 0: User Accounts */}
      {activeTab === 0 && (
        <>
          <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
              <TextField
                size="small"
                placeholder="Search users by name or email..."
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
              {canPerformAction('user:write') && (
                <Button
                  variant="contained"
                  size="small"
                  startIcon={<UserPlus size={16} />}
                  onClick={() => setInviteOpen(true)}
                  sx={{ borderRadius: 2 }}
                >
                  Invite Organization User
                </Button>
              )}
            </Box>
          </Card>

          <Card sx={{ bgcolor: '#0f172a' }}>
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>User</TableCell>
                    <TableCell>Organization Tenant</TableCell>
                    <TableCell>RBAC Role</TableCell>
                    <TableCell>MFA Authentication</TableCell>
                    <TableCell>Last Active</TableCell>
                    <TableCell>Account State</TableCell>
                    <TableCell align="right">Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {filteredUsers.map(u => (
                    <TableRow key={u.id} hover>
                      <TableCell>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                          <Box
                            sx={{
                              width: 34,
                              height: 34,
                              borderRadius: '50%',
                              bgcolor: 'rgba(59, 130, 246, 0.1)',
                              color: '#60a5fa',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              fontWeight: 700,
                            }}
                          >
                            {u.name.charAt(0)}
                          </Box>
                          <Box>
                            <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                              {u.name}
                            </Typography>
                            <Typography variant="caption" sx={{ color: '#64748b' }}>
                              {u.email}
                            </Typography>
                          </Box>
                        </Box>
                      </TableCell>
                      <TableCell sx={{ color: '#cbd5e1', fontSize: '0.8rem' }}>
                        {u.organizationName}
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={u.role.replace('_', ' ').toUpperCase()}
                          sx={{
                            height: 20,
                            fontSize: '0.675rem',
                            fontWeight: 700,
                            bgcolor: u.role.includes('admin') ? 'rgba(139, 92, 246, 0.2)' : 'rgba(59, 130, 246, 0.2)',
                            color: u.role.includes('admin') ? '#c4b5fd' : '#60a5fa',
                          }}
                        />
                      </TableCell>
                      <TableCell>
                        {u.mfaEnabled ? (
                          <Chip size="small" icon={<CheckCircle2 size={12} />} label="Enforced (FIDO2)" sx={{ height: 20, fontSize: '0.65rem', bgcolor: 'rgba(16, 185, 129, 0.15)', color: '#34d399' }} />
                        ) : (
                          <Chip size="small" label="Not Configured" sx={{ height: 20, fontSize: '0.65rem', bgcolor: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24' }} />
                        )}
                      </TableCell>
                      <TableCell sx={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                        {u.lastLogin.includes('T') ? new Date(u.lastLogin).toLocaleString() : u.lastLogin}
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={u.status.toUpperCase()}
                          sx={{
                            height: 20,
                            fontSize: '0.65rem',
                            bgcolor: u.status === 'active' ? 'rgba(16, 185, 129, 0.15)' : 'rgba(239, 68, 68, 0.15)',
                            color: u.status === 'active' ? '#34d399' : '#f87171',
                          }}
                        />
                      </TableCell>
                      <TableCell align="right">
                        {canPerformAction('user:write') && u.id !== currentUser.id && (
                          <Button size="small" color={u.status === 'active' ? 'error' : 'success'} onClick={() => handleToggleStatus(u)}>
                            {u.status === 'active' ? 'Suspend' : 'Activate'}
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Card>
        </>
      )}

      {/* Tab 1: RBAC Permission Matrix */}
      {activeTab === 1 && (
        <Grid container spacing={2}>
          {ROLES_INFO.map(r => (
            <Grid item xs={12} md={6} key={r.role}>
              <Card sx={{ p: 2.5, bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.15)' }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1 }}>
                  <ShieldCheck size={20} color="#3b82f6" />
                  <Typography variant="subtitle1" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                    {r.title}
                  </Typography>
                </Box>
                <Typography variant="body2" sx={{ color: '#94a3b8', mb: 2, fontSize: '0.825rem' }}>
                  {r.desc}
                </Typography>
                <Box sx={{ p: 1.5, bgcolor: '#090e1a', borderRadius: 1.5 }}>
                  <Typography variant="caption" sx={{ color: '#64748b', fontWeight: 700, display: 'block', mb: 0.5 }}>
                    Role Capabilities:
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#cbd5e1' }}>
                    {r.role === 'platform_admin' && 'Full Root Administration • Multi-Tenant Configuration • Master Security Keys'}
                    {r.role === 'org_admin' && 'Manage Organization Fleet • Push Policy Syncs • Invite/Revoke Users • Export Audit Reports'}
                    {r.role === 'soc_analyst' && 'Live Event Telemetry • Alert Triage • Policy Authoring & Testing • Forensics'}
                    {r.role === 'incident_responder' && 'Forensic Timeline • Execute & Verify Endpoint Containment • Close Incidents'}
                    {r.role === 'auditor' && 'Immutable Audit Logs • Policy Compliance Reviews • Export Compliance CSV/PDF'}
                    {r.role === 'report_viewer' && 'Executive Metrics Overview • High-Level Reports & Visualizations'}
                  </Typography>
                </Box>
              </Card>
            </Grid>
          ))}
        </Grid>
      )}

      {/* Invite Modal */}
      <Dialog open={inviteOpen} onClose={() => setInviteOpen(false)} maxWidth="sm" fullWidth PaperProps={{ sx: { bgcolor: '#0f172a', borderRadius: 2 } }}>
        <DialogTitle sx={{ color: '#f8fafc', fontWeight: 700 }}>Invite Security User</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          <TextField
            label="Full Name"
            fullWidth
            required
            value={name}
            onChange={e => setName(e.target.value)}
          />
          <TextField
            label="Corporate Email Address"
            fullWidth
            required
            type="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
          />
          <TextField
            select
            label="Role Assignment"
            fullWidth
            value={role}
            onChange={e => setRole(e.target.value as UserRole)}
            SelectProps={{ native: true }}
          >
            {ROLES_INFO.map(r => (
              <option key={r.role} value={r.role}>{r.title}</option>
            ))}
          </TextField>
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setInviteOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={handleInvite}>Send Invitation</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

