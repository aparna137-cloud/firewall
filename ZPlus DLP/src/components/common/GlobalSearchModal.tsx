import React, { useState, useEffect } from 'react';
import {
  Dialog,
  DialogContent,
  TextField,
  InputAdornment,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Typography,
  Box,
  Chip,
} from '@mui/material';
import {
  Search,
  Shield,
  Laptop,
  AlertTriangle,
  FileText,
  Layers,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { Endpoint, DLPPolicy, DLPAlert, DLPEvent } from '../../types';

interface GlobalSearchModalProps {
  open: boolean;
  onClose: () => void;
}

export const GlobalSearchModal: React.FC<GlobalSearchModalProps> = ({ open, onClose }) => {
  const [query, setQuery] = useState('');
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [policies, setPolicies] = useState<DLPPolicy[]>([]);
  const [alerts, setAlerts] = useState<DLPAlert[]>([]);
  const [events, setEvents] = useState<DLPEvent[]>([]);
  const navigate = useNavigate();

  useEffect(() => {
    if (open) {
      setQuery('');
      apiService.getEndpoints().then(setEndpoints);
      apiService.getPolicies().then(setPolicies);
      apiService.getAlerts().then(setAlerts);
      apiService.getEvents().then(setEvents);
    }
  }, [open]);

  const q = query.trim().toLowerCase();

  const filteredEndpoints = q
    ? endpoints.filter(e => e.hostname.toLowerCase().includes(q) || e.assignedUser.toLowerCase().includes(q) || e.deviceId.toLowerCase().includes(q))
    : endpoints.slice(0, 3);

  const filteredPolicies = q
    ? policies.filter(p => p.name.toLowerCase().includes(q) || p.dataClassifications.some(c => c.toLowerCase().includes(q)))
    : policies.slice(0, 3);

  const filteredAlerts = q
    ? alerts.filter(a => a.title.toLowerCase().includes(q) || a.hostname.toLowerCase().includes(q) || a.id.toLowerCase().includes(q))
    : alerts.slice(0, 3);

  const filteredEvents = q
    ? events.filter(e => e.source.toLowerCase().includes(q) || e.destination.toLowerCase().includes(q) || e.username.toLowerCase().includes(q))
    : [];

  const handleSelect = (path: string) => {
    navigate(path);
    onClose();
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="md"
      fullWidth
      PaperProps={{
        sx: {
          backgroundColor: '#0f172a',
          backgroundImage: 'none',
          border: '1px solid rgba(148, 163, 184, 0.2)',
          borderRadius: 3,
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.7)',
          overflow: 'hidden',
        },
      }}
    >
      <Box sx={{ p: 2, borderBottom: '1px solid rgba(148, 163, 184, 0.12)' }}>
        <TextField
          autoFocus
          fullWidth
          placeholder="Search events, alerts, endpoints, policies (Press ESC to close)..."
          value={query}
          onChange={e => setQuery(e.target.value)}
          variant="standard"
          InputProps={{
            disableUnderline: true,
            startAdornment: (
              <InputAdornment position="start">
                <Search size={22} color="#60a5fa" />
              </InputAdornment>
            ),
            sx: {
              fontSize: '1.1rem',
              color: '#f8fafc',
              '& input::placeholder': { color: '#64748b', opacity: 1 },
            },
          }}
        />
      </Box>

      <DialogContent sx={{ p: 1.5, maxHeight: '65vh', overflowY: 'auto' }}>
        {/* Endpoints Section */}
        {filteredEndpoints.length > 0 && (
          <Box sx={{ mb: 2 }}>
            <Typography variant="caption" sx={{ px: 2, py: 0.5, color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
              Endpoints ({filteredEndpoints.length})
            </Typography>
            <List dense disablePadding>
              {filteredEndpoints.map(ep => (
                <ListItem key={ep.id} disablePadding>
                  <ListItemButton
                    onClick={() => handleSelect(`/endpoints?id=${ep.id}`)}
                    sx={{ borderRadius: 1.5, mx: 1, '&:hover': { bgcolor: 'rgba(59, 130, 246, 0.1)' } }}
                  >
                    <ListItemIcon sx={{ minWidth: 36 }}>
                      <Laptop size={18} color="#3b82f6" />
                    </ListItemIcon>
                    <ListItemText
                      primary={
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                            {ep.hostname}
                          </Typography>
                          <Chip
                            size="small"
                            label={ep.status}
                            sx={{
                              height: 18,
                              fontSize: '0.65rem',
                              bgcolor: ep.status === 'online' ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)',
                              color: ep.status === 'online' ? '#34d399' : '#f87171',
                            }}
                          />
                        </Box>
                      }
                      secondary={`${ep.assignedUser} • ${ep.os}`}
                    />
                  </ListItemButton>
                </ListItem>
              ))}
            </List>
          </Box>
        )}

        {/* Alerts Section */}
        {filteredAlerts.length > 0 && (
          <Box sx={{ mb: 2 }}>
            <Typography variant="caption" sx={{ px: 2, py: 0.5, color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
              Alerts ({filteredAlerts.length})
            </Typography>
            <List dense disablePadding>
              {filteredAlerts.map(alt => (
                <ListItem key={alt.id} disablePadding>
                  <ListItemButton
                    onClick={() => handleSelect(`/alerts?id=${alt.id}`)}
                    sx={{ borderRadius: 1.5, mx: 1, '&:hover': { bgcolor: 'rgba(239, 68, 68, 0.1)' } }}
                  >
                    <ListItemIcon sx={{ minWidth: 36 }}>
                      <AlertTriangle size={18} color={alt.severity === 'critical' ? '#ef4444' : '#f59e0b'} />
                    </ListItemIcon>
                    <ListItemText
                      primary={
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                            {alt.title}
                          </Typography>
                          <Chip
                            size="small"
                            label={`Risk ${alt.riskScore}`}
                            sx={{ height: 18, fontSize: '0.65rem', bgcolor: 'rgba(239, 68, 68, 0.2)', color: '#f87171' }}
                          />
                        </Box>
                      }
                      secondary={`${alt.hostname} • ${alt.username}`}
                    />
                  </ListItemButton>
                </ListItem>
              ))}
            </List>
          </Box>
        )}

        {/* Policies Section */}
        {filteredPolicies.length > 0 && (
          <Box sx={{ mb: 2 }}>
            <Typography variant="caption" sx={{ px: 2, py: 0.5, color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
              DLP Policies ({filteredPolicies.length})
            </Typography>
            <List dense disablePadding>
              {filteredPolicies.map(pol => (
                <ListItem key={pol.id} disablePadding>
                  <ListItemButton
                    onClick={() => handleSelect(`/policies?id=${pol.id}`)}
                    sx={{ borderRadius: 1.5, mx: 1, '&:hover': { bgcolor: 'rgba(139, 92, 246, 0.1)' } }}
                  >
                    <ListItemIcon sx={{ minWidth: 36 }}>
                      <Shield size={18} color="#8b5cf6" />
                    </ListItemIcon>
                    <ListItemText
                      primary={
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                            {pol.name}
                          </Typography>
                          <Chip
                            size="small"
                            label={pol.action.toUpperCase()}
                            sx={{ height: 18, fontSize: '0.65rem', bgcolor: pol.action === 'block' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)', color: pol.action === 'block' ? '#f87171' : '#fbbf24' }}
                          />
                        </Box>
                      }
                      secondary={pol.description}
                    />
                  </ListItemButton>
                </ListItem>
              ))}
            </List>
          </Box>
        )}

        {/* Events Section */}
        {filteredEvents.length > 0 && (
          <Box sx={{ mb: 1 }}>
            <Typography variant="caption" sx={{ px: 2, py: 0.5, color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>
              Matched Events ({filteredEvents.length})
            </Typography>
            <List dense disablePadding>
              {filteredEvents.slice(0, 4).map(evt => (
                <ListItem key={evt.id} disablePadding>
                  <ListItemButton
                    onClick={() => handleSelect(`/events?id=${evt.id}`)}
                    sx={{ borderRadius: 1.5, mx: 1, '&:hover': { bgcolor: 'rgba(6, 182, 212, 0.1)' } }}
                  >
                    <ListItemIcon sx={{ minWidth: 36 }}>
                      <Layers size={18} color="#06b6d4" />
                    </ListItemIcon>
                    <ListItemText
                      primary={
                        <Typography variant="body2" sx={{ fontWeight: 600, color: '#f8fafc' }}>
                          {evt.eventType} • {evt.username}
                        </Typography>
                      }
                      secondary={`File: ${evt.source}`}
                    />
                  </ListItemButton>
                </ListItem>
              ))}
            </List>
          </Box>
        )}

        {q && filteredEndpoints.length === 0 && filteredAlerts.length === 0 && filteredPolicies.length === 0 && filteredEvents.length === 0 && (
          <Box sx={{ p: 4, textAlign: 'center' }}>
            <FileText size={40} color="#475569" style={{ marginBottom: 12 }} />
            <Typography variant="body1" sx={{ color: '#94a3b8' }}>
              No matches found for "{query}"
            </Typography>
            <Typography variant="caption" sx={{ color: '#64748b' }}>
              Try searching by hostname, user email, policy keyword, or alert title
            </Typography>
          </Box>
        )}
      </DialogContent>
    </Dialog>
  );
};

