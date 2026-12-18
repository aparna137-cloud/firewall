import React, { useState } from 'react';
import {
  Box,
  Typography,
  IconButton,
  Button,
  Menu,
  MenuItem,
  Badge,
  Chip,
  Tooltip,
  Divider,
} from '@mui/material';
import {
  RotateCcw,
  Bell,
  Building2,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Flame,
} from 'lucide-react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useDlp } from '../context/DlpContext';
import { UserRole } from '../types';

const PAGE_TITLES: Record<string, { title: string; subtitle: string }> = {
  '/dashboard': { title: 'Security Overview Dashboard', subtitle: 'Real-time telemetry, threat metrics, and endpoint health distribution' },
  '/endpoints': { title: 'Windows Endpoint Inventory & Protection', subtitle: 'Agent heartbeat status, driver verification, and USB device control' },
  '/events': { title: 'DLP Event Telemetry & Activity Monitoring', subtitle: 'Near real-time inspection, file transfers, and policy decisions' },
  '/policies': { title: 'DLP Policy Management & Rule Engine', subtitle: 'Sensitive data classification, destination controls, and enforcement rules' },
  '/alerts': { title: 'Security Alerts & Risk Triage', subtitle: 'Rule-based alert queue, risk score factors, and analyst assignment' },
  '/incidents': { title: 'Incident Response & Forensics Console', subtitle: 'Correlated investigation timeline, containment actions, and remediation' },
  '/investigation': { title: 'Unified Investigation & Correlation Graph', subtitle: 'End-to-end timeline connecting user activity, evidence, and incident lifecycle' },
  '/analytics': { title: 'Risk Analytics & Threat Distribution', subtitle: 'Explainable risk scoring model, anomalous behaviors, and policy violations' },
  '/reports': { title: 'Compliance & Executive DLP Reports', subtitle: 'Audit-ready reports, policy effectiveness, and exportable forensic summaries' },
  '/admin/users': { title: 'Users, Roles & Access Control', subtitle: 'Role-permission matrix, organization tenant boundaries, and credential lifecycle' },
  '/audit-logs': { title: 'Immutable Audit Trail', subtitle: 'Traceable administrative activities, policy modifications, and export operations' },
  '/settings': { title: 'System & Agent Configuration', subtitle: 'FastAPI backend connection, Windows kernel driver parameters, and SIEM forwarders' },
};

const ORGANIZATIONS = [
  'ZPlus Cybersecure HQ',
  'EMEA Security Operations Center',
  'APAC Research & Engineering Lab',
  'US Government & Defense Branch',
];

const ROLES: { role: UserRole; label: string }[] = [
  { role: 'platform_admin', label: 'Platform Administrator (Full Access)' },
  { role: 'org_admin', label: 'Organization Administrator' },
  { role: 'soc_analyst', label: 'SOC Security Analyst' },
  { role: 'incident_responder', label: 'Incident Responder' },
  { role: 'auditor', label: 'Compliance Auditor (Read-Only)' },
  { role: 'report_viewer', label: 'Executive Report Viewer' },
];

export const Topbar: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const { currentUser, switchRole, currentOrg, setCurrentOrg } = useAuth();
  const { lastSyncTime, triggerRefresh, notify } = useDlp();

  // Menus
  const [orgAnchor, setOrgAnchor] = useState<null | HTMLElement>(null);
  const [roleAnchor, setRoleAnchor] = useState<null | HTMLElement>(null);
  const [notifAnchor, setNotifAnchor] = useState<null | HTMLElement>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const currentMeta = PAGE_TITLES[location.pathname] || {
    title: 'Security Console',
    subtitle: 'ZPLUS Enterprise Data Loss Prevention',
  };

  const handleRefresh = () => {
    setIsRefreshing(true);
    triggerRefresh();
    notify('Dashboard and telemetry refreshed', 'info');
    setTimeout(() => setIsRefreshing(false), 600);
  };

  return (
    <Box
      sx={{
        height: 68,
        bgcolor: '#080d1a',
        borderBottom: '1px solid rgba(148, 163, 184, 0.12)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        px: 3,
        flexShrink: 0,
      }}
    >
      {/* Page Title & Breadcrumb */}
      <Box sx={{ display: 'flex', flexDirection: 'column' }}>
        <Typography variant="h6" sx={{ fontSize: '1.05rem', fontWeight: 700, color: '#f8fafc', letterSpacing: '-0.01em' }}>
          {currentMeta.title}
        </Typography>
        <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.75rem' }}>
          {currentMeta.subtitle}
        </Typography>
      </Box>

      {/* Right Action Bar */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
        {/* Organization Switcher */}
        <Button
          size="small"
          onClick={e => setOrgAnchor(e.currentTarget)}
          startIcon={<Building2 size={16} color="#60a5fa" />}
          sx={{
            bgcolor: 'rgba(255, 255, 255, 0.04)',
            color: '#cbd5e1',
            border: '1px solid rgba(148, 163, 184, 0.15)',
            borderRadius: 2,
            px: 1.5,
            py: 0.6,
            fontSize: '0.775rem',
            '&:hover': { bgcolor: 'rgba(255, 255, 255, 0.08)' },
          }}
        >
          {currentOrg}
        </Button>
        <Menu
          anchorEl={orgAnchor}
          open={Boolean(orgAnchor)}
          onClose={() => setOrgAnchor(null)}
          PaperProps={{
            sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.15)', borderRadius: 2, minWidth: 240 },
          }}
        >
          <Box sx={{ px: 2, py: 1 }}>
            <Typography variant="caption" sx={{ color: '#64748b', fontWeight: 700, textTransform: 'uppercase' }}>
              Switch Organization Tenant
            </Typography>
          </Box>
          <Divider sx={{ borderColor: 'rgba(148, 163, 184, 0.1)' }} />
          {ORGANIZATIONS.map(org => (
            <MenuItem
              key={org}
              selected={org === currentOrg}
              onClick={() => {
                setCurrentOrg(org);
                setOrgAnchor(null);
                notify(`Switched active tenant to ${org}`);
              }}
              sx={{ fontSize: '0.825rem', py: 1 }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                {org === currentOrg && <CheckCircle2 size={16} color="#10b981" />}
                <Typography variant="body2" sx={{ color: org === currentOrg ? '#60a5fa' : '#cbd5e1', fontWeight: org === currentOrg ? 600 : 400 }}>
                  {org}
                </Typography>
              </Box>
            </MenuItem>
          ))}
        </Menu>

        {/* Role Switcher Pill */}
        <Tooltip title="Switch Active RBAC Role (Test Permission Enforcement)">
          <Chip
            size="small"
            icon={<ShieldCheck size={14} color="#a78bfa" />}
            label={`Role: ${currentUser.role.replace('_', ' ').toUpperCase()}`}
            onClick={e => setRoleAnchor(e.currentTarget)}
            sx={{
              bgcolor: 'rgba(139, 92, 246, 0.12)',
              color: '#c4b5fd',
              border: '1px solid rgba(139, 92, 246, 0.3)',
              cursor: 'pointer',
              fontWeight: 600,
              fontSize: '0.725rem',
              '&:hover': { bgcolor: 'rgba(139, 92, 246, 0.22)' },
            }}
          />
        </Tooltip>
        <Menu
          anchorEl={roleAnchor}
          open={Boolean(roleAnchor)}
          onClose={() => setRoleAnchor(null)}
          PaperProps={{
            sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.15)', borderRadius: 2, minWidth: 260 },
          }}
        >
          <Box sx={{ px: 2, py: 1 }}>
            <Typography variant="caption" sx={{ color: '#64748b', fontWeight: 700, textTransform: 'uppercase' }}>
              Select RBAC Test Role
            </Typography>
          </Box>
          <Divider sx={{ borderColor: 'rgba(148, 163, 184, 0.1)' }} />
          {ROLES.map(r => (
            <MenuItem
              key={r.role}
              selected={currentUser.role === r.role}
              onClick={async () => {
                await switchRole(r.role);
                setRoleAnchor(null);
                triggerRefresh();
                notify(`Switched role to ${r.label}`);
              }}
              sx={{ fontSize: '0.825rem', py: 1 }}
            >
              {r.label}
            </MenuItem>
          ))}
        </Menu>

        {/* Refresh button with timestamp */}
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.8, bgcolor: 'rgba(255, 255, 255, 0.03)', px: 1, py: 0.4, borderRadius: 2, border: '1px solid rgba(148, 163, 184, 0.08)' }}>
          <Tooltip title="Refresh Data Telemetry">
            <IconButton size="small" onClick={handleRefresh} sx={{ color: '#94a3b8', p: 0.5, animation: isRefreshing ? 'spin 0.6s linear infinite' : 'none' }}>
              <RotateCcw size={16} />
            </IconButton>
          </Tooltip>
          <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.675rem' }}>
            {lastSyncTime}
          </Typography>
        </Box>

        {/* Notification Bell */}
        <Tooltip title="Critical Security Alerts">
          <IconButton size="small" onClick={e => setNotifAnchor(e.currentTarget)} sx={{ color: '#94a3b8', p: 0.8, bgcolor: 'rgba(255, 255, 255, 0.04)', borderRadius: 2 }}>
            <Badge badgeContent={4} color="error" variant="standard">
              <Bell size={18} />
            </Badge>
          </IconButton>
        </Tooltip>
        <Menu
          anchorEl={notifAnchor}
          open={Boolean(notifAnchor)}
          onClose={() => setNotifAnchor(null)}
          PaperProps={{
            sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', borderRadius: 2, width: 340, p: 0.5 },
          }}
        >
          <Box sx={{ px: 2, py: 1.2, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
              Active Security Alerts
            </Typography>
            <Chip size="small" label="4 Critical/High" color="error" sx={{ height: 18, fontSize: '0.65rem' }} />
          </Box>
          <Divider sx={{ borderColor: 'rgba(148, 163, 184, 0.1)' }} />
          <MenuItem
            onClick={() => { setNotifAnchor(null); navigate('/alerts?id=alt-501'); }}
            sx={{ py: 1.2, display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 0.5 }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <AlertTriangle size={15} color="#ef4444" />
              <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                RSA Private Master Key Blocked
              </Typography>
            </Box>
            <Typography variant="caption" sx={{ color: '#94a3b8', fontSize: '0.7rem' }}>
              Endpoint SEC-WIN11-ENG-04 • Kingston USB Flash
            </Typography>
          </MenuItem>
          <MenuItem
            onClick={() => { setNotifAnchor(null); navigate('/incidents?id=inc-101'); }}
            sx={{ py: 1.2, display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 0.5 }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Flame size={15} color="#f59e0b" />
              <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.8rem' }}>
                P1 Incident: Multi-Vector IP Exfiltration
              </Typography>
            </Box>
            <Typography variant="caption" sx={{ color: '#94a3b8', fontSize: '0.7rem' }}>
              Correlated cross-endpoint activity • Status: Investigating
            </Typography>
          </MenuItem>
          <Divider sx={{ borderColor: 'rgba(148, 163, 184, 0.1)' }} />
          <Box sx={{ p: 1, textAlign: 'center' }}>
            <Button size="small" fullWidth onClick={() => { setNotifAnchor(null); navigate('/alerts'); }} sx={{ fontSize: '0.75rem' }}>
              View All Alerts & Incidents
            </Button>
          </Box>
        </Menu>
      </Box>
    </Box>
  );
};

