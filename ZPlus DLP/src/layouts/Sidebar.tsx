import React from 'react';
import {
  Box,
  Typography,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Divider,
  Chip,
  IconButton,
  Tooltip,
} from '@mui/material';
import {
  LayoutDashboard,
  Laptop,
  Activity,
  Shield,
  AlertTriangle,
  Flame,
  SearchCode,
  BarChart3,
  FileSpreadsheet,
  Users,
  ScrollText,
  Settings,
  Search,
  ChevronLeft,
  ChevronRight,
  LogOut,
  HelpCircle,
  Circle,
} from 'lucide-react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useDlp } from '../context/DlpContext';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
}

interface NavItem {
  label: string;
  path: string;
  icon: React.ReactNode;
  badge?: string | number;
  badgeColor?: 'default' | 'primary' | 'secondary' | 'error' | 'info' | 'success' | 'warning';
  requiredPermission?: string;
}

export const Sidebar: React.FC<SidebarProps> = ({ collapsed, onToggleCollapse }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const { currentUser, currentOrg, logout, canPerformAction } = useAuth();
  const { backendStatus, backendLatency, setGlobalSearchOpen } = useDlp();

  const monitorItems: NavItem[] = [
    { label: 'Overview', path: '/dashboard', icon: <LayoutDashboard size={20} /> },
    { label: 'Endpoints', path: '/endpoints', icon: <Laptop size={20} />, badge: '7' },
    { label: 'Event Monitoring', path: '/events', icon: <Activity size={20} />, badge: 'LIVE', badgeColor: 'info' },
    { label: 'DLP Policies', path: '/policies', icon: <Shield size={20} /> },
    { label: 'Alerts', path: '/alerts', icon: <AlertTriangle size={20} />, badge: '4', badgeColor: 'error' },
    { label: 'Incidents', path: '/incidents', icon: <Flame size={20} />, badge: '2', badgeColor: 'warning' },
  ];

  const investigateItems: NavItem[] = [
    { label: 'Investigation', path: '/investigation', icon: <SearchCode size={20} /> },
    { label: 'Risk & Analytics', path: '/analytics', icon: <BarChart3 size={20} /> },
    { label: 'Reports', path: '/reports', icon: <FileSpreadsheet size={20} /> },
  ];

  const adminItems: NavItem[] = [
    { label: 'Users & Roles', path: '/admin/users', icon: <Users size={20} />, requiredPermission: 'user:read' },
    { label: 'Audit Logs', path: '/audit-logs', icon: <ScrollText size={20} />, requiredPermission: 'audit:read' },
    { label: 'Settings', path: '/settings', icon: <Settings size={20} /> },
  ];

  const renderSection = (title: string, items: NavItem[]) => {
    const visibleItems = items.filter(
      item => !item.requiredPermission || canPerformAction(item.requiredPermission)
    );

    if (visibleItems.length === 0) return null;

    return (
      <Box sx={{ mb: 2 }}>
        {!collapsed && (
          <Typography
            variant="caption"
            sx={{
              px: 3,
              py: 0.5,
              display: 'block',
              fontSize: '0.675rem',
              fontWeight: 700,
              letterSpacing: '0.08em',
              color: '#64748b',
              textTransform: 'uppercase',
            }}
          >
            {title}
          </Typography>
        )}
        <List dense disablePadding>
          {visibleItems.map(item => {
            const isSelected = location.pathname === item.path || (item.path !== '/dashboard' && location.pathname.startsWith(item.path));
            return (
              <ListItem key={item.path} disablePadding sx={{ display: 'block', px: 1.5, my: 0.3 }}>
                <Tooltip title={collapsed ? item.label : ''} placement="right">
                  <ListItemButton
                    onClick={() => navigate(item.path)}
                    sx={{
                      minHeight: 40,
                      borderRadius: 2,
                      px: collapsed ? 1.5 : 2,
                      justifyContent: collapsed ? 'center' : 'initial',
                      backgroundColor: isSelected ? 'rgba(59, 130, 246, 0.15)' : 'transparent',
                      borderLeft: isSelected ? '3px solid #3b82f6' : '3px solid transparent',
                      color: isSelected ? '#60a5fa' : '#94a3b8',
                      '&:hover': {
                        backgroundColor: isSelected ? 'rgba(59, 130, 246, 0.22)' : 'rgba(255, 255, 255, 0.04)',
                        color: '#f8fafc',
                      },
                    }}
                  >
                    <ListItemIcon
                      sx={{
                        minWidth: 0,
                        mr: collapsed ? 0 : 1.75,
                        justifyContent: 'center',
                        color: isSelected ? '#3b82f6' : '#94a3b8',
                      }}
                    >
                      {item.icon}
                    </ListItemIcon>
                    {!collapsed && (
                      <ListItemText
                        primary={item.label}
                        primaryTypographyProps={{
                          fontSize: '0.875rem',
                          fontWeight: isSelected ? 600 : 500,
                          color: isSelected ? '#f8fafc' : '#cbd5e1',
                        }}
                      />
                    )}
                    {!collapsed && item.badge && (
                      <Chip
                        size="small"
                        label={item.badge}
                        color={item.badgeColor || 'default'}
                        sx={{
                          height: 18,
                          fontSize: '0.65rem',
                          fontWeight: 700,
                          px: 0.5,
                        }}
                      />
                    )}
                  </ListItemButton>
                </Tooltip>
              </ListItem>
            );
          })}
        </List>
      </Box>
    );
  };

  return (
    <Box
      sx={{
        width: collapsed ? 72 : 270,
        flexShrink: 0,
        height: '100vh',
        bgcolor: '#080d1a',
        borderRight: '1px solid rgba(148, 163, 184, 0.12)',
        display: 'flex',
        flexDirection: 'column',
        transition: 'width 0.2s cubic-bezier(0.4, 0, 0.2, 1)',
        position: 'relative',
        zIndex: 10,
        userSelect: 'none',
      }}
    >
      {/* Brand Header */}
      <Box
        sx={{
          p: 2,
          display: 'flex',
          alignItems: 'center',
          justifyContent: collapsed ? 'center' : 'space-between',
          borderBottom: '1px solid rgba(148, 163, 184, 0.08)',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, cursor: 'pointer' }} onClick={() => navigate('/dashboard')}>
          <Box
            sx={{
              width: 36,
              height: 36,
              borderRadius: 2,
              background: 'linear-gradient(135deg, #1d4ed8 0%, #3b82f6 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 4px 12px rgba(37, 99, 235, 0.4)',
              flexShrink: 0,
            }}
          >
            <Shield size={22} color="#ffffff" />
          </Box>
          {!collapsed && (
            <Box>
              <Typography variant="subtitle1" sx={{ fontWeight: 800, fontSize: '0.95rem', lineHeight: 1.1, color: '#f8fafc', letterSpacing: '0.02em' }}>
                ZPLUS <span style={{ color: '#3b82f6' }}>DLP</span>
              </Typography>
              <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.675rem', fontWeight: 600 }}>
                Enterprise Protection
              </Typography>
            </Box>
          )}
        </Box>
        <IconButton size="small" onClick={onToggleCollapse} sx={{ color: '#64748b', '&:hover': { color: '#f8fafc' } }}>
          {collapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
        </IconButton>
      </Box>

      {/* Global Search Input Button */}
      {!collapsed ? (
        <Box sx={{ px: 2, py: 1.5 }}>
          <Box
            onClick={() => setGlobalSearchOpen(true)}
            sx={{
              display: 'flex',
              alignItems: 'center',
              gap: 1.2,
              px: 1.5,
              py: 0.9,
              borderRadius: 2,
              bgcolor: 'rgba(255, 255, 255, 0.04)',
              border: '1px solid rgba(148, 163, 184, 0.12)',
              cursor: 'pointer',
              color: '#64748b',
              transition: 'all 0.15s ease',
              '&:hover': {
                bgcolor: 'rgba(255, 255, 255, 0.08)',
                borderColor: 'rgba(59, 130, 246, 0.4)',
                color: '#cbd5e1',
              },
            }}
          >
            <Search size={16} />
            <Typography variant="body2" sx={{ fontSize: '0.8rem', flexGrow: 1, color: '#94a3b8' }}>
              Search events, alerts...
            </Typography>
            <Box sx={{ px: 0.8, py: 0.2, bgcolor: 'rgba(255, 255, 255, 0.06)', borderRadius: 1, fontSize: '0.65rem', fontWeight: 700, color: '#94a3b8' }}>
              Ctrl+K
            </Box>
          </Box>
        </Box>
      ) : (
        <Box sx={{ p: 1, display: 'flex', justifyContent: 'center' }}>
          <Tooltip title="Search (Ctrl+K)" placement="right">
            <IconButton onClick={() => setGlobalSearchOpen(true)} sx={{ color: '#94a3b8' }}>
              <Search size={18} />
            </IconButton>
          </Tooltip>
        </Box>
      )}

      {/* Navigation Sections */}
      <Box sx={{ flexGrow: 1, overflowY: 'auto', py: 1 }}>
        {renderSection('Monitor', monitorItems)}
        {renderSection('Investigate', investigateItems)}
        {renderSection('Administration', adminItems)}
      </Box>

      <Divider sx={{ borderColor: 'rgba(148, 163, 184, 0.08)' }} />

      {/* Footer Status & User Card */}
      <Box sx={{ p: 1.5, bgcolor: '#060a14' }}>
        {/* Backend Status indicator */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 1,
            px: 1,
            py: 0.8,
            mb: 1,
            borderRadius: 1.5,
            bgcolor: backendStatus === 'connected' ? 'rgba(16, 185, 129, 0.1)' : 'rgba(59, 130, 246, 0.1)',
            border: '1px solid ' + (backendStatus === 'connected' ? 'rgba(16, 185, 129, 0.2)' : 'rgba(59, 130, 246, 0.2)'),
          }}
        >
          <Circle size={8} fill={backendStatus === 'connected' ? '#10b981' : '#3b82f6'} color={backendStatus === 'connected' ? '#10b981' : '#3b82f6'} />
          {!collapsed && (
            <Box sx={{ display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
              <Typography variant="caption" sx={{ color: '#f8fafc', fontWeight: 600, fontSize: '0.7rem' }}>
                {backendStatus === 'connected' ? 'FastAPI Backend: Connected' : 'Engine: Integrated Core'}
              </Typography>
              <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.625rem' }}>
                Latency: {backendLatency}ms • Real-time
              </Typography>
            </Box>
          )}
        </Box>

        {/* User profile row */}
        {!collapsed ? (
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', px: 1, pt: 0.5 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, overflow: 'hidden' }}>
              <Box
                sx={{
                  width: 30,
                  height: 30,
                  borderRadius: '50%',
                  bgcolor: '#1e293b',
                  color: '#60a5fa',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontWeight: 700,
                  fontSize: '0.75rem',
                  border: '1px solid rgba(148, 163, 184, 0.2)',
                }}
              >
                {currentUser.name.charAt(0)}
              </Box>
              <Box sx={{ overflow: 'hidden' }}>
                <Typography variant="body2" sx={{ fontWeight: 600, fontSize: '0.775rem', color: '#f8fafc', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {currentUser.name}
                </Typography>
                <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.65rem', display: 'block', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {currentUser.role.replace('_', ' ').toUpperCase()} • {currentOrg.split(' ')[0]}
                </Typography>
              </Box>
            </Box>
            <Box sx={{ display: 'flex' }}>
              <Tooltip title="Help & Docs">
                <IconButton size="small" onClick={() => navigate('/settings?tab=help')} sx={{ color: '#64748b', p: 0.5 }}>
                  <HelpCircle size={15} />
                </IconButton>
              </Tooltip>
              <Tooltip title="Sign Out">
                <IconButton size="small" onClick={() => { logout(); navigate('/login'); }} sx={{ color: '#64748b', p: 0.5, '&:hover': { color: '#ef4444' } }}>
                  <LogOut size={15} />
                </IconButton>
              </Tooltip>
            </Box>
          </Box>
        ) : (
          <Box sx={{ display: 'flex', justifyContent: 'center' }}>
            <Tooltip title={`${currentUser.name} (${currentUser.role})`} placement="right">
              <Box
                sx={{
                  width: 30,
                  height: 30,
                  borderRadius: '50%',
                  bgcolor: '#1e293b',
                  color: '#60a5fa',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontWeight: 700,
                  fontSize: '0.75rem',
                }}
              >
                {currentUser.name.charAt(0)}
              </Box>
            </Tooltip>
          </Box>
        )}
      </Box>
    </Box>
  );
};

