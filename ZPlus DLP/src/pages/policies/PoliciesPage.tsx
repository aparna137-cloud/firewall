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
  Switch,
  TextField,
  InputAdornment,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Grid,
  Tabs,
  Tab,
  LinearProgress,
  Tooltip,
  Alert,
} from '@mui/material';
import {
  Shield,
  Plus,
  Search,
  Edit2,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  Play,
  RotateCcw,
  Usb,
  Globe,
  Clipboard,
  Printer,
  Cloud,
} from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import { apiService } from '../../services/api-client';
import { useDlp } from '../../context/DlpContext';
import { useAuth } from '../../context/AuthContext';
import { DLPPolicy, PolicyAction, DestinationChannel, SeverityLevel, DataClassification } from '../../types';

export const PoliciesPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { refreshKey, triggerRefresh, notify } = useDlp();
  const { canPerformAction } = useAuth();

  const [policies, setPolicies] = useState<DLPPolicy[]>([]);
  const [search, setSearch] = useState('');
  const [channelFilter, setChannelFilter] = useState('all');

  // Policy Builder Modal State
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<Partial<DLPPolicy> | null>(null);
  const [editorTab, setEditorTab] = useState(0);

  // Form Fields
  const [formName, setFormName] = useState('');
  const [formDesc, setFormDesc] = useState('');
  const [formCategory, setFormCategory] = useState<DLPPolicy['category']>('device_control');
  const [formChannel, setFormChannel] = useState<DestinationChannel>('removable_usb');
  const [formAction, setFormAction] = useState<PolicyAction>('block');
  const [formSeverity, setFormSeverity] = useState<SeverityLevel>('critical');
  const [formPriority, setFormPriority] = useState<number>(1);
  const [formClassifications, setFormClassifications] = useState<DataClassification[]>(['CONFIDENTIAL_PII']);
  const [formPatterns, setFormPatterns] = useState('CreditCardRegex, SSNRegex, PrivateAPIKeyPattern');
  const [formKeywords, setFormKeywords] = useState('CONFIDENTIAL, SECRET_KEY, PAYROLL');
  const [formExtensions, setFormExtensions] = useState('.xlsx, .pdf, .docx, .pem');
  const [formUsbVendors, setFormUsbVendors] = useState('VID_0781:PID_5583');
  const [formUsbSerials, setFormUsbSerials] = useState('CORP-SEC-ENCR-9901');
  const [formEnabled, setFormEnabled] = useState(true);

  // Dry-run simulator in modal
  const [simText, setSimText] = useState('Employee Record: John Doe, SSN: 123-45-6789, Salary: $120,000');
  const [simFilename, setSimFilename] = useState('Employee_Salaries.xlsx');
  const [simResult, setSimResult] = useState<any>(null);

  // Delete modal
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);

  useEffect(() => {
    apiService.getPolicies().then(data => {
      setPolicies(data);
      const idParam = searchParams.get('id');
      if (idParam) {
        const found = data.find(p => p.id === idParam);
        if (found) handleOpenEdit(found);
      }
    });
  }, [refreshKey, searchParams]);

  const handleOpenCreate = () => {
    setEditingPolicy(null);
    setFormName('');
    setFormDesc('');
    setFormCategory('device_control');
    setFormChannel('removable_usb');
    setFormAction('block');
    setFormSeverity('critical');
    setFormPriority(policies.length + 1);
    setFormClassifications(['CONFIDENTIAL_PII']);
    setFormPatterns('CreditCardRegex, SSNRegex');
    setFormKeywords('CONFIDENTIAL, SALARY');
    setFormExtensions('.xlsx, .pdf, .docx');
    setFormUsbVendors('');
    setFormUsbSerials('');
    setFormEnabled(true);
    setSimResult(null);
    setEditorTab(0);
    setEditorOpen(true);
  };

  const handleOpenEdit = (p: DLPPolicy) => {
    setEditingPolicy(p);
    setFormName(p.name);
    setFormDesc(p.description);
    setFormCategory(p.category);
    setFormChannel(p.destination);
    setFormAction(p.action);
    setFormSeverity(p.severity);
    setFormPriority(p.priority);
    setFormClassifications(p.dataClassifications);
    setFormPatterns(p.detectionCriteria.patterns.join(', '));
    setFormKeywords(p.detectionCriteria.keywords.join(', '));
    setFormExtensions(p.detectionCriteria.fileExtensions.join(', '));
    setFormUsbVendors(p.exceptions.usbVendorIds.join(', '));
    setFormUsbSerials(p.exceptions.usbSerialNumbers.join(', '));
    setFormEnabled(p.enabled);
    setSimResult(null);
    setEditorTab(0);
    setEditorOpen(true);
  };

  const handleSavePolicy = async () => {
    if (!formName.trim()) {
      notify('Policy name is required', 'warning');
      return;
    }

    const payload: Partial<DLPPolicy> = {
      ...(editingPolicy?.id ? { id: editingPolicy.id } : {}),
      name: formName,
      description: formDesc,
      category: formCategory,
      destination: formChannel,
      action: formAction,
      severity: formSeverity,
      priority: formPriority,
      enabled: formEnabled,
      dataClassifications: formClassifications,
      detectionCriteria: {
        patterns: formPatterns.split(',').map(s => s.trim()).filter(Boolean),
        keywords: formKeywords.split(',').map(s => s.trim()).filter(Boolean),
        fileExtensions: formExtensions.split(',').map(s => s.trim()).filter(Boolean),
      },
      exceptions: {
        usbVendorIds: formUsbVendors.split(',').map(s => s.trim()).filter(Boolean),
        usbSerialNumbers: formUsbSerials.split(',').map(s => s.trim()).filter(Boolean),
        userWhitelist: [],
      },
    };

    try {
      const saved = await apiService.savePolicy(payload);
      notify(`Policy "${saved.name}" successfully deployed and broadcast to fleet`);
      setEditorOpen(false);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleToggle = async (policy: DLPPolicy) => {
    try {
      await apiService.togglePolicy(policy.id, !policy.enabled);
      notify(`Policy "${policy.name}" is now ${!policy.enabled ? 'Enabled' : 'Disabled'}`);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const handleDelete = async () => {
    if (!deleteConfirmId) return;
    try {
      await apiService.deletePolicy(deleteConfirmId);
      notify('Policy successfully removed', 'info');
      setDeleteConfirmId(null);
      triggerRefresh();
    } catch (err: any) {
      notify(err.message, 'error');
    }
  };

  const runSimulation = () => {
    const criteria = {
      patterns: formPatterns.split(',').map(s => s.trim()).filter(Boolean),
      keywords: formKeywords.split(',').map(s => s.trim()).filter(Boolean),
      fileExtensions: formExtensions.split(',').map(s => s.trim()).filter(Boolean),
    };
    const res = apiService.testPolicyRules(simText, simFilename, formChannel, criteria);
    setSimResult(res);
  };

  const filteredPolicies = policies.filter(p => {
    const matchesSearch = p.name.toLowerCase().includes(search.toLowerCase()) || p.description.toLowerCase().includes(search.toLowerCase());
    const matchesChannel = channelFilter === 'all' || p.destination === channelFilter;
    return matchesSearch && matchesChannel;
  });

  const getChannelIcon = (ch: DestinationChannel) => {
    switch (ch) {
      case 'removable_usb': return <Usb size={16} color="#3b82f6" />;
      case 'browser_upload': return <Globe size={16} color="#06b6d4" />;
      case 'clipboard': return <Clipboard size={16} color="#f59e0b" />;
      case 'print': return <Printer size={16} color="#8b5cf6" />;
      case 'cloud_storage': return <Cloud size={16} color="#34d399" />;
      default: return <Shield size={16} color="#94a3b8" />;
    }
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      {/* Top Banner Alert */}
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
          <strong>Policy Synchronization & Enforcement:</strong> Rules modified here are assigned revision increments and broadcast to Windows agents. Endpoint mini-filter drivers enforce decisions locally even when offline.
        </Typography>
      </Alert>

      {/* Control Bar */}
      <Card sx={{ p: 2, bgcolor: '#0f172a' }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 2 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flexGrow: 1, maxWidth: 600 }}>
            <TextField
              size="small"
              fullWidth
              placeholder="Search policy name, rules, or criteria..."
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
              value={channelFilter}
              onChange={e => setChannelFilter(e.target.value)}
              SelectProps={{ native: true }}
              sx={{ minWidth: 180, bgcolor: 'rgba(255, 255, 255, 0.03)', borderRadius: 2 }}
            >
              <option value="all">All Channels</option>
              <option value="removable_usb">Removable USB</option>
              <option value="browser_upload">Browser Upload</option>
              <option value="clipboard">Clipboard</option>
              <option value="print">Printer</option>
              <option value="cloud_storage">Cloud Storage</option>
            </TextField>
          </Box>

          {canPerformAction('policy:write') && (
            <Button
              variant="contained"
              size="small"
              startIcon={<Plus size={16} />}
              onClick={handleOpenCreate}
              sx={{ borderRadius: 2 }}
            >
              Create DLP Policy
            </Button>
          )}
        </Box>
      </Card>

      {/* Policies List Table */}
      <Card sx={{ bgcolor: '#0f172a' }}>
        <TableContainer>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Policy Name & Description</TableCell>
                <TableCell>Channel</TableCell>
                <TableCell>Classification</TableCell>
                <TableCell>Action</TableCell>
                <TableCell>Severity</TableCell>
                <TableCell>Fleet Sync Status</TableCell>
                <TableCell>Status</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredPolicies.map(pol => (
                <TableRow key={pol.id} hover>
                  <TableCell sx={{ maxWidth: 320 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                      <Box sx={{ p: 1, bgcolor: 'rgba(139, 92, 246, 0.1)', borderRadius: 2, color: '#8b5cf6' }}>
                        <Shield size={18} />
                      </Box>
                      <Box>
                        <Typography variant="body2" sx={{ fontWeight: 700, color: '#f8fafc' }}>
                          {pol.name}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>
                          {pol.description}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#64748b', fontSize: '0.675rem' }}>
                          Rev v{pol.version} • By {pol.modifiedBy}
                        </Typography>
                      </Box>
                    </Box>
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      {getChannelIcon(pol.destination)}
                      <Typography variant="body2" sx={{ color: '#cbd5e1', fontSize: '0.8rem' }}>
                        {pol.destination.replace('_', ' ').toUpperCase()}
                      </Typography>
                    </Box>
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                      {pol.dataClassifications.map(c => (
                        <Chip
                          key={c}
                          size="small"
                          label={c.replace('_', ' ')}
                          sx={{ height: 20, fontSize: '0.625rem', bgcolor: 'rgba(59, 130, 246, 0.12)', color: '#60a5fa' }}
                        />
                      ))}
                    </Box>
                  </TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={pol.action.toUpperCase()}
                      sx={{
                        height: 22,
                        fontSize: '0.675rem',
                        fontWeight: 800,
                        bgcolor:
                          pol.action === 'block'
                            ? 'rgba(239, 68, 68, 0.2)'
                            : pol.action === 'alert'
                            ? 'rgba(245, 158, 11, 0.2)'
                            : 'rgba(16, 185, 129, 0.2)',
                        color:
                          pol.action === 'block'
                            ? '#f87171'
                            : pol.action === 'alert'
                            ? '#fbbf24'
                            : '#34d399',
                      }}
                    />
                  </TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={pol.severity.toUpperCase()}
                      sx={{
                        height: 20,
                        fontSize: '0.65rem',
                        fontWeight: 700,
                        bgcolor: pol.severity === 'critical' ? 'rgba(239, 68, 68, 0.15)' : 'rgba(245, 158, 11, 0.15)',
                        color: pol.severity === 'critical' ? '#ef4444' : '#f59e0b',
                      }}
                    />
                  </TableCell>
                  <TableCell sx={{ minWidth: 160 }}>
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                      <Typography variant="caption" sx={{ color: '#94a3b8' }}>
                        {pol.syncStatus.syncedEndpoints}/{pol.syncStatus.totalEndpoints} Endpoints
                      </Typography>
                      <Typography variant="caption" sx={{ color: '#10b981', fontWeight: 700 }}>
                        {Math.round((pol.syncStatus.syncedEndpoints / pol.syncStatus.totalEndpoints) * 100)}%
                      </Typography>
                    </Box>
                    <LinearProgress
                      variant="determinate"
                      value={(pol.syncStatus.syncedEndpoints / pol.syncStatus.totalEndpoints) * 100}
                      sx={{ height: 4, borderRadius: 2, bgcolor: 'rgba(148, 163, 184, 0.1)' }}
                    />
                  </TableCell>
                  <TableCell>
                    <Switch
                      size="small"
                      checked={pol.enabled}
                      disabled={!canPerformAction('policy:write')}
                      onChange={() => handleToggle(pol)}
                    />
                  </TableCell>
                  <TableCell align="right">
                    <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 0.5 }}>
                      <Tooltip title="Edit Policy">
                        <IconButton size="small" onClick={() => handleOpenEdit(pol)} sx={{ color: '#94a3b8' }}>
                          <Edit2 size={16} />
                        </IconButton>
                      </Tooltip>
                      {canPerformAction('policy:delete') && (
                        <Tooltip title="Delete Policy">
                          <IconButton size="small" onClick={() => setDeleteConfirmId(pol.id)} sx={{ color: '#64748b', '&:hover': { color: '#ef4444' } }}>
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

      {/* 8-Step Full Policy Editor & Simulator Dialog */}
      <Dialog
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        maxWidth="md"
        fullWidth
        PaperProps={{
          sx: { bgcolor: '#0f172a', border: '1px solid rgba(148, 163, 184, 0.2)', borderRadius: 3 },
        }}
      >
        <DialogTitle sx={{ color: '#f8fafc', fontWeight: 800, pb: 1 }}>
          {editingPolicy ? `Edit DLP Policy: ${formName}` : 'Create New Enterprise DLP Policy'}
        </DialogTitle>

        {/* Tab switcher */}
        <Box sx={{ borderBottom: '1px solid rgba(148, 163, 184, 0.12)', px: 3 }}>
          <Tabs value={editorTab} onChange={(_, val) => setEditorTab(val)}>
            <Tab label="1. General & Action" sx={{ fontSize: '0.8rem', textTransform: 'none' }} />
            <Tab label="2. Detection & Criteria" sx={{ fontSize: '0.8rem', textTransform: 'none' }} />
            <Tab label="3. Scope & Exceptions" sx={{ fontSize: '0.8rem', textTransform: 'none' }} />
            <Tab label="4. Dry-Run Simulator" sx={{ fontSize: '0.8rem', textTransform: 'none', color: '#10b981' }} />
          </Tabs>
        </Box>

        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 3 }}>
          {/* Tab 0: General & Action */}
          {editorTab === 0 && (
            <Grid container spacing={2}>
              <Grid item xs={12}>
                <TextField
                  label="Policy Name"
                  fullWidth
                  required
                  placeholder="e.g. Block PII & Financial Records on USB Removable Storage"
                  value={formName}
                  onChange={e => setFormName(e.target.value)}
                />
              </Grid>
              <Grid item xs={12}>
                <TextField
                  label="Description & Security Intent"
                  fullWidth
                  multiline
                  rows={2}
                  placeholder="Explains the compliance requirement and reason for policy enforcement..."
                  value={formDesc}
                  onChange={e => setFormDesc(e.target.value)}
                />
              </Grid>
              <Grid item xs={12} sm={6}>
                <TextField
                  select
                  label="Destination / Channel"
                  fullWidth
                  value={formChannel}
                  onChange={e => setFormChannel(e.target.value as DestinationChannel)}
                  SelectProps={{ native: true }}
                >
                  <option value="removable_usb">Removable Media (USB Mass Storage)</option>
                  <option value="browser_upload">Browser File Upload</option>
                  <option value="clipboard">Clipboard Inspection</option>
                  <option value="cloud_storage">Cloud Storage Sync</option>
                  <option value="print">Printer Spooler</option>
                </TextField>
              </Grid>
              <Grid item xs={12} sm={6}>
                <TextField
                  select
                  label="Enforcement Action"
                  fullWidth
                  value={formAction}
                  onChange={e => setFormAction(e.target.value as PolicyAction)}
                  SelectProps={{ native: true }}
                >
                  <option value="block">Block Operation (Kernel Driver Denial)</option>
                  <option value="alert">Alert (Log Telemetry & Raise Security Alert)</option>
                  <option value="allow">Allow / Audit Only (Silent Monitor)</option>
                </TextField>
              </Grid>
              <Grid item xs={12} sm={6}>
                <TextField
                  select
                  label="Alert Severity"
                  fullWidth
                  value={formSeverity}
                  onChange={e => setFormSeverity(e.target.value as SeverityLevel)}
                  SelectProps={{ native: true }}
                >
                  <option value="critical">Critical (Immediate Incident Candidate)</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </TextField>
              </Grid>
              <Grid item xs={12} sm={6}>
                <TextField
                  label="Rule Evaluation Priority"
                  type="number"
                  fullWidth
                  value={formPriority}
                  onChange={e => setFormPriority(Number(e.target.value))}
                  helperText="Lower numbers evaluate first (1 = Highest)"
                />
              </Grid>
            </Grid>
          )}

          {/* Tab 1: Detection & Criteria */}
          {editorTab === 1 && (
            <Grid container spacing={2}>
              <Grid item xs={12}>
                <TextField
                  label="Detection Regular Expressions / Patterns"
                  fullWidth
                  placeholder="e.g. CreditCardRegex, SSNRegex, PrivateAPIKeyPattern"
                  value={formPatterns}
                  onChange={e => setFormPatterns(e.target.value)}
                  helperText="Comma-separated pattern identifiers verified by policy engine"
                />
              </Grid>
              <Grid item xs={12}>
                <TextField
                  label="Sensitive Keywords & Watermarks"
                  fullWidth
                  placeholder="e.g. CONFIDENTIAL, SECRET_KEY, SALARY, INTERNAL_USE_ONLY"
                  value={formKeywords}
                  onChange={e => setFormKeywords(e.target.value)}
                  helperText="Case-insensitive keyword dictionary matching"
                />
              </Grid>
              <Grid item xs={12}>
                <TextField
                  label="Target File Extensions"
                  fullWidth
                  placeholder="e.g. .xlsx, .pdf, .docx, .zip, .pem, .cpp"
                  value={formExtensions}
                  onChange={e => setFormExtensions(e.target.value)}
                  helperText="Specify extensions or * for all file writes"
                />
              </Grid>
            </Grid>
          )}

          {/* Tab 2: Scope & Exceptions */}
          {editorTab === 2 && (
            <Grid container spacing={2}>
              <Grid item xs={12}>
                <TextField
                  label="Approved Corporate USB Vendor IDs (VID:PID Whitelist)"
                  fullWidth
                  placeholder="e.g. VID_0781:PID_5583, VID_0951:PID_1666"
                  value={formUsbVendors}
                  onChange={e => setFormUsbVendors(e.target.value)}
                  helperText="Authorized hardware device IDs permitted to bypass block"
                />
              </Grid>
              <Grid item xs={12}>
                <TextField
                  label="Approved Hardware Serial Numbers"
                  fullWidth
                  placeholder="e.g. CORP-SEC-ENCR-9901, CORP-SEC-ENCR-9902"
                  value={formUsbSerials}
                  onChange={e => setFormUsbSerials(e.target.value)}
                  helperText="Tamper-proof hardware serial whitelist"
                />
              </Grid>
            </Grid>
          )}

          {/* Tab 3: Built-in Policy Dry-Run Match Simulator */}
          {editorTab === 3 && (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <Alert severity="info" variant="outlined" sx={{ borderRadius: 2 }}>
                <Typography variant="body2" sx={{ fontSize: '0.8rem' }}>
                  <strong>Safety Simulator:</strong> Test sample content or filenames against your configured detection patterns and keywords before broadcasting to endpoints.
                </Typography>
              </Alert>
              <Grid container spacing={2}>
                <Grid item xs={12} sm={6}>
                  <TextField
                    label="Test Filename"
                    fullWidth
                    size="small"
                    value={simFilename}
                    onChange={e => setSimFilename(e.target.value)}
                  />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <Button
                    variant="contained"
                    color="success"
                    startIcon={<Play size={16} />}
                    onClick={runSimulation}
                    sx={{ height: 40, width: '100%' }}
                  >
                    Simulate Rule Match
                  </Button>
                </Grid>
                <Grid item xs={12}>
                  <TextField
                    label="Sample File Body / Text Payload to Test"
                    fullWidth
                    multiline
                    rows={3}
                    value={simText}
                    onChange={e => setSimText(e.target.value)}
                  />
                </Grid>
              </Grid>

              {simResult && (
                <Card sx={{ p: 2, bgcolor: simResult.matched ? 'rgba(239, 68, 68, 0.1)' : 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(148, 163, 184, 0.2)' }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700, color: simResult.matched ? '#f87171' : '#34d399', mb: 1 }}>
                    {simResult.simulatedDecision}
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#cbd5e1', display: 'block' }}>
                    Patterns Matched: {simResult.matchedPatterns.length ? simResult.matchedPatterns.join(', ') : 'None'}
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#cbd5e1', display: 'block' }}>
                    Keywords Matched: {simResult.matchedKeywords.length ? simResult.matchedKeywords.join(', ') : 'None'}
                  </Typography>
                  <Typography variant="caption" sx={{ color: '#cbd5e1', display: 'block' }}>
                    File Extension Match: {simResult.matchedExtension ? 'YES' : 'NO'}
                  </Typography>
                </Card>
              )}
            </Box>
          )}
        </DialogContent>

        <DialogActions sx={{ p: 2.5, borderTop: '1px solid rgba(148, 163, 184, 0.1)' }}>
          <Button onClick={() => setEditorOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={handleSavePolicy}>
            Deploy Policy
          </Button>
        </DialogActions>
      </Dialog>

      {/* Delete Confirmation */}
      <Dialog
        open={Boolean(deleteConfirmId)}
        onClose={() => setDeleteConfirmId(null)}
        maxWidth="xs"
        fullWidth
        PaperProps={{ sx: { bgcolor: '#0f172a', border: '1px solid rgba(239, 68, 68, 0.3)', borderRadius: 3 } }}
      >
        <DialogTitle sx={{ color: '#ef4444', fontWeight: 700 }}>
          Delete Policy Rule
        </DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: '#cbd5e1' }}>
            Are you sure you want to delete this policy? The rule will be removed from all enrolled Windows agents.
          </Typography>
        </DialogContent>
        <DialogActions sx={{ p: 2 }}>
          <Button onClick={() => setDeleteConfirmId(null)}>Cancel</Button>
          <Button variant="contained" color="error" onClick={handleDelete}>Delete</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

