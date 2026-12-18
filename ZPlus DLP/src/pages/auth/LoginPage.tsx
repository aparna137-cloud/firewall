import React, { useState } from 'react';
import {
  Box,
  Card,
  Typography,
  TextField,
  Button,
  Divider,
  Chip,
  Alert,
} from '@mui/material';
import { Shield, ArrowRight } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { useDlp } from '../../context/DlpContext';
import { UserRole } from '../../types';

export const LoginPage: React.FC = () => {
  const [email, setEmail] = useState('elena.rostova@zplus.io');
  const [password, setPassword] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const { login, switchRole } = useAuth();
  const { triggerRefresh } = useDlp();
  const navigate = useNavigate();

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setLoading(true);
    try {
      await login(email, password);
      triggerRefresh();
      navigate('/dashboard');
    } catch (err: any) {
      setErrorMsg(err?.message || 'Sign-in failed');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickLogin = async (userEmail: string, role: UserRole) => {
    setErrorMsg(null);
    setEmail(userEmail);
    setLoading(true);
    try {
      await login(userEmail);
      await switchRole(role);
      triggerRefresh();
      navigate('/dashboard');
    } catch (err: any) {
      setErrorMsg(err?.message || 'Quick login failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box
      sx={{
        minHeight: '100vh',
        width: '100vw',
        bgcolor: '#070c18',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        p: 2,
        backgroundImage: 'radial-gradient(ellipse at 50% 20%, rgba(37, 99, 235, 0.15) 0%, transparent 60%)',
      }}
    >
      <Card
        sx={{
          maxWidth: 480,
          width: '100%',
          p: 4,
          bgcolor: '#0f172a',
          border: '1px solid rgba(148, 163, 184, 0.18)',
          borderRadius: 3,
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.8)',
        }}
      >
        <Box sx={{ textAlign: 'center', mb: 3 }}>
          <Box
            sx={{
              width: 52,
              height: 52,
              borderRadius: 2.5,
              background: 'linear-gradient(135deg, #1d4ed8 0%, #3b82f6 100%)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 8px 20px rgba(37, 99, 235, 0.4)',
              mb: 2,
            }}
          >
            <Shield size={30} color="#ffffff" />
          </Box>
          <Typography variant="h5" sx={{ fontWeight: 800, color: '#f8fafc', letterSpacing: '-0.02em' }}>
            ZPLUS <span style={{ color: '#3b82f6' }}>DLP</span> Console
          </Typography>
          <Typography variant="body2" sx={{ color: '#94a3b8', mt: 0.5 }}>
            Enterprise Data Loss Prevention & Security Operations
          </Typography>
        </Box>

        {errorMsg && (
          <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
            {errorMsg}
          </Alert>
        )}

        <form onSubmit={handleLogin}>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <TextField
              label="Corporate Email Address"
              fullWidth
              type="email"
              value={email}
              onChange={e => setEmail(e.target.value)}
            />
            <TextField
              label="Password"
              fullWidth
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
            />
            <Button
              type="submit"
              variant="contained"
              size="large"
              disabled={loading}
              endIcon={<ArrowRight size={18} />}
              sx={{ py: 1.2, borderRadius: 2, mt: 1, fontWeight: 700 }}
            >
              {loading ? 'Signing In...' : 'Sign In to Security Console'}
            </Button>
          </Box>
        </form>

        <Divider sx={{ my: 3, borderColor: 'rgba(148, 163, 184, 0.12)' }}>
          <Typography variant="caption" sx={{ color: '#64748b', textTransform: 'uppercase', fontWeight: 600 }}>
            One-Click Demo Roles
          </Typography>
        </Divider>

        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
          <Button
            size="small"
            variant="outlined"
            disabled={loading}
            onClick={() => handleQuickLogin('elena.rostova@zplus.io', 'platform_admin')}
            sx={{ justifyContent: 'space-between', borderRadius: 2, py: 0.8, borderColor: 'rgba(148, 163, 184, 0.2)' }}
          >
            <Typography variant="caption" sx={{ color: '#f8fafc', fontWeight: 600 }}>
              Elena Rostova (Platform Admin)
            </Typography>
            <Chip size="small" label="ROOT ACCESS" sx={{ height: 18, fontSize: '0.6rem', bgcolor: 'rgba(139, 92, 246, 0.2)', color: '#c4b5fd' }} />
          </Button>

          <Button
            size="small"
            variant="outlined"
            disabled={loading}
            onClick={() => handleQuickLogin('alex.kumar@zplus.io', 'soc_analyst')}
            sx={{ justifyContent: 'space-between', borderRadius: 2, py: 0.8, borderColor: 'rgba(148, 163, 184, 0.2)' }}
          >
            <Typography variant="caption" sx={{ color: '#f8fafc', fontWeight: 600 }}>
              Alex Kumar (Lead SOC Analyst)
            </Typography>
            <Chip size="small" label="TRIAGE & POLICIES" sx={{ height: 18, fontSize: '0.6rem', bgcolor: 'rgba(59, 130, 246, 0.2)', color: '#60a5fa' }} />
          </Button>

          <Button
            size="small"
            variant="outlined"
            disabled={loading}
            onClick={() => handleQuickLogin('sarah.miller@zplus.io', 'incident_responder')}
            sx={{ justifyContent: 'space-between', borderRadius: 2, py: 0.8, borderColor: 'rgba(148, 163, 184, 0.2)' }}
          >
            <Typography variant="caption" sx={{ color: '#f8fafc', fontWeight: 600 }}>
              Sarah Miller (Incident Responder)
            </Typography>
            <Chip size="small" label="CONTAINMENT" sx={{ height: 18, fontSize: '0.6rem', bgcolor: 'rgba(245, 158, 11, 0.2)', color: '#fbbf24' }} />
          </Button>

          <Button
            size="small"
            variant="outlined"
            disabled={loading}
            onClick={() => handleQuickLogin('rachel.adams@zplus.io', 'auditor')}
            sx={{ justifyContent: 'space-between', borderRadius: 2, py: 0.8, borderColor: 'rgba(148, 163, 184, 0.2)' }}
          >
            <Typography variant="caption" sx={{ color: '#f8fafc', fontWeight: 600 }}>
              Rachel Adams (Compliance Auditor)
            </Typography>
            <Chip size="small" label="READ-ONLY AUDIT" sx={{ height: 18, fontSize: '0.6rem', bgcolor: 'rgba(16, 185, 129, 0.2)', color: '#34d399' }} />
          </Button>
        </Box>

        <Box sx={{ mt: 3, textAlign: 'center' }}>
          <Typography variant="caption" sx={{ color: '#64748b' }}>
            Connected to ZPLUS Windows Fleet Telemetry Engine • FIPS 140-3
          </Typography>
        </Box>
      </Card>
    </Box>
  );
};
