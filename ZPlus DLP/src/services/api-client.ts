import axios, { AxiosInstance } from 'axios';
import {
  Endpoint,
  DLPPolicy,
  DLPEvent,
  DLPAlert,
  DLPIncident,
  UserAccount,
  AuditRecord,
  DashboardMetrics,
  DataClassification,
  DestinationChannel,
  EventType,
  AlertStatus,
  IncidentStatus,
  IncidentPriority,
  PolicyCategory,
  PolicyAction,
  SeverityLevel,
  UserRole,
} from '../types';
import {
  initialEndpoints,
  initialPolicies,
  initialEvents,
  initialAlerts,
  initialIncidents,
  initialUsers,
  initialAuditLogs,
} from './mock-data';

const STORAGE_KEYS = {
  ENDPOINTS: 'zplus_dlp_endpoints',
  POLICIES: 'zplus_dlp_policies',
  EVENTS: 'zplus_dlp_events',
  ALERTS: 'zplus_dlp_alerts',
  INCIDENTS: 'zplus_dlp_incidents',
  USERS: 'zplus_dlp_users',
  AUDIT_LOGS: 'zplus_dlp_audit_logs',
  SETTINGS: 'zplus_dlp_settings',
  BACKEND_URL: 'zplus_dlp_backend_url',
  ACCESS_TOKEN: 'zplus_access_token',
};

function loadFromStorage<T>(key: string, fallback: T): T {
  try {
    const item = localStorage.getItem(key);
    return item ? JSON.parse(item) : fallback;
  } catch {
    return fallback;
  }
}

function saveToStorage<T>(key: string, data: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(data));
  } catch (e) {
    console.error('Storage quota exceeded or unavailable', e);
  }
}

// --- Backend <-> Frontend Mappers ---

function mapBackendEndpoint(raw: any): Endpoint {
  const statusMap: Record<string, Endpoint['status']> = {
    active: 'online',
    online: 'online',
    offline: 'offline',
    unhealthy: 'unhealthy',
    pending: 'pending',
    disabled: 'offline',
  };
  return {
    id: String(raw.id),
    hostname: raw.hostname || '',
    deviceId: raw.device_id || `EP-${raw.id}`,
    assignedUser: raw.assigned_user || '',
    os: raw.operating_system || '',
    agentVersion: raw.agent_version || '',
    status: statusMap[raw.status] || 'pending',
    lastCheckIn: raw.last_seen_at || raw.created_at || new Date().toISOString(),
    enforcementStatus: raw.enforcement_status || 'inactive',
    enforcementVerifiedAt: raw.enforcement_verified_at || 'Pending Verification',
    ipAddress: raw.ip_address || '',
    macAddress: raw.mac_address || '',
    usbDeviceControlEnforced: Boolean(raw.usb_device_control_enforced),
    appliedPoliciesCount: raw.applied_policies_count ?? 0,
    policySyncVersion: raw.policy_sync_version || 'Pending Sync',
    healthMetrics: raw.health_metrics || {
      cpuUsage: 0,
      memoryUsage: 0,
      diskSpace: 0,
      agentUptime: '-',
    },
    diagnostics: raw.diagnostics || {
      lastSyncStatus: 'Pending sync',
      kernelDriverLoaded: Boolean(raw.usb_device_control_enforced),
      tamperProtection: false,
    },
  };
}

function mapBackendPolicy(raw: any): DLPPolicy {
  const classifications: DataClassification[] =
    Array.isArray(raw.data_classifications) && raw.data_classifications.length
      ? raw.data_classifications
      : [((raw.data_classification || 'CONFIDENTIAL_PII').toUpperCase() as DataClassification)];

  return {
    id: String(raw.id),
    name: raw.name,
    description: raw.description || '',
    category: (raw.category || 'data_protection') as PolicyCategory,
    dataClassifications: classifications,
    destination: (raw.destination_type || 'removable_usb') as DestinationChannel,
    action: (raw.action || 'alert') as PolicyAction,
    severity: (raw.severity || 'medium') as SeverityLevel,
    priority: raw.priority ?? 1,
    enabled: Boolean(raw.is_enabled),
    scope: raw.scope || { type: 'organization', targets: ['All Endpoints'] },
    detectionCriteria: raw.detection_criteria || {
      patterns: [],
      keywords: [],
      fileExtensions: [],
    },
    exceptions: raw.exceptions || {
      usbVendorIds: [],
      usbSerialNumbers: [],
      userWhitelist: [],
    },
    syncStatus: raw.sync_status || {
      totalEndpoints: 0,
      syncedEndpoints: 0,
      lastSyncedAt: raw.created_at || new Date().toISOString(),
    },
    modifiedAt: raw.modified_at || raw.created_at || new Date().toISOString(),
    modifiedBy: raw.modified_by || 'admin@zplus.io',
    version: raw.version ?? 1,
  };
}

function mapBackendEvent(raw: any): DLPEvent {
  const eventTypeMap: Record<string, EventType> = {
    USB_FILE_WRITE: 'USB_FILE_WRITE',
    USB_STORAGE_CONNECT: 'USB_STORAGE_CONNECT',
    CLIPBOARD_COPY: 'CLIPBOARD_COPY',
    FILE_TRANSFER: 'FILE_TRANSFER',
    PRINT_JOB: 'PRINT_JOB',
    BROWSER_UPLOAD: 'BROWSER_UPLOAD',
    CLOUD_SYNC: 'CLOUD_SYNC',
    process_execution: 'FILE_TRANSFER',
  };
  return {
    id: String(raw.id),
    timestamp: raw.occurred_at || new Date().toISOString(),
    endpointId: raw.endpoint_id != null ? String(raw.endpoint_id) : '0',
    hostname: raw.hostname || (raw.endpoint_id ? `ENDPOINT-${raw.endpoint_id}` : 'UNKNOWN-HOST'),
    username: raw.username || 'unknown@zplus.io',
    eventType: eventTypeMap[raw.event_type] || (raw.event_type as EventType) || 'FILE_TRANSFER',
    source: raw.source || '-',
    destination: raw.destination || '-',
    dataClassification: ((raw.data_classification || 'UNCLASSIFIED') as DataClassification),
    policyDecision: (raw.policy_decision || 'allowed') as DLPEvent['policyDecision'],
    matchedPolicyId: raw.matched_policy_id != null ? String(raw.matched_policy_id) : undefined,
    matchedPolicyName: raw.matched_policy_name || undefined,
    matchedRuleId: raw.matched_rule_id || undefined,
    decisionReason: raw.decision_reason || 'Telemetry recorded by endpoint agent.',
    decisionEvidence: raw.decision_evidence || {},
    riskScore: raw.risk_score ?? 0,
    riskFactors: Array.isArray(raw.risk_factors) ? raw.risk_factors : [],
    alertId: raw.alert_id != null ? String(raw.alert_id) : undefined,
    incidentId: raw.incident_id != null ? String(raw.incident_id) : undefined,
    collectionStatus: (raw.collection_status || 'verified') as DLPEvent['collectionStatus'],
  };
}

function mapBackendAlert(raw: any): DLPAlert {
  const statusMap: Record<string, AlertStatus> = {
    open: 'new',
    new: 'new',
    investigating: 'in_review',
    in_review: 'in_review',
    triaged: 'triaged',
    resolved: 'resolved',
    false_positive: 'false_positive',
  };
  return {
    id: String(raw.id),
    title: raw.title,
    severity: (raw.severity || 'medium') as SeverityLevel,
    riskScore: raw.risk_score ?? 0,
    endpointId: raw.endpoint_id != null ? String(raw.endpoint_id) : '0',
    hostname: raw.hostname || 'UNKNOWN-HOST',
    username: raw.username || 'unknown@zplus.io',
    matchedPolicyId: raw.policy_id != null ? String(raw.policy_id) : '0',
    matchedPolicyName: raw.matched_policy_name || 'DLP Policy Rule',
    timestamp: raw.created_at || new Date().toISOString(),
    status: statusMap[raw.status] || 'new',
    assignedTo: raw.assigned_to || undefined,
    incidentId: raw.incident_id != null ? String(raw.incident_id) : undefined,
    evidenceCount: raw.evidence_count ?? 1,
    description: raw.description || raw.title,
    recommendation: raw.recommendation || 'Investigate alert context and verify endpoint enforcement.',
    resolutionNotes: raw.resolution_notes || undefined,
    resolvedAt: raw.resolved_at || undefined,
    resolvedBy: raw.resolved_by || undefined,
  };
}

function mapBackendIncident(raw: any): DLPIncident {
  const statusMap: Record<string, IncidentStatus> = {
    open: 'open',
    investigating: 'investigating',
    contained: 'contained',
    remediated: 'remediated',
    resolved: 'closed',
    closed: 'closed',
  };
  return {
    id: String(raw.id),
    title: raw.title,
    priority: (raw.priority || 'P2 - High') as IncidentPriority,
    status: statusMap[raw.status] || 'open',
    owner: raw.owner || 'soc@zplus.io',
    createdAt: raw.created_at || new Date().toISOString(),
    updatedAt: raw.updated_at || raw.created_at || new Date().toISOString(),
    affectedEndpoints: Array.isArray(raw.affected_endpoints) ? raw.affected_endpoints.map(String) : [],
    affectedUsers: Array.isArray(raw.affected_users) ? raw.affected_users : [],
    linkedAlertIds: Array.isArray(raw.linked_alert_ids)
      ? raw.linked_alert_ids.map(String)
      : raw.alert_id != null
      ? [String(raw.alert_id)]
      : [],
    linkedEventIds: Array.isArray(raw.linked_event_ids) ? raw.linked_event_ids.map(String) : [],
    timeline: Array.isArray(raw.timeline) ? raw.timeline : [],
    containmentAction: raw.containment_action || undefined,
    summary: raw.description || '',
    closureReason: raw.closure_reason || undefined,
  };
}

function mapBackendUser(raw: any, orgName = ''): UserAccount {
  const roleMap: Record<string, UserRole> = {
    platform_admin: 'platform_admin',
    org_admin: 'org_admin',
    soc_analyst: 'soc_analyst',
    incident_responder: 'incident_responder',
    auditor: 'auditor',
    report_viewer: 'report_viewer',
    security_admin_soc: 'soc_analyst',
    manager: 'incident_responder',
    hr: 'auditor',
    manager_hr: 'report_viewer',
    employee: 'report_viewer',
  };
  return {
    id: String(raw.id),
    name: raw.full_name || raw.username,
    email: raw.email,
    role: roleMap[raw.role] || 'soc_analyst',
    organizationId: String(raw.organization_id),
    organizationName: orgName,
    status: (raw.status || (raw.is_active ? 'active' : 'suspended')) as UserAccount['status'],
    mfaEnabled: Boolean(raw.mfa_enabled),
    lastLogin: raw.last_login_at || 'Never',
  };
}

function mapBackendAuditLog(raw: any): AuditRecord {
  let parsedDetails: Record<string, any> = {};
  if (raw.details) {
    try {
      parsedDetails = typeof raw.details === 'string' ? JSON.parse(raw.details) : raw.details;
    } catch {
      parsedDetails = { raw: raw.details };
    }
  }
  const outcomeUpper = String(raw.outcome || 'SUCCESS').toUpperCase();
  const outcome: AuditRecord['outcome'] =
    outcomeUpper === 'FAILED' || outcomeUpper === 'FAILURE'
      ? 'FAILED'
      : outcomeUpper === 'DENIED'
      ? 'DENIED'
      : 'SUCCESS';

  const catUpper = String(raw.category || raw.resource_type || 'POLICY').toUpperCase();
  const allowedCats: AuditRecord['category'][] = [
    'AUTHENTICATION',
    'POLICY',
    'ENDPOINT',
    'ALERT',
    'INCIDENT',
    'USER',
    'SETTINGS',
    'EXPORT',
  ];
  const category = allowedCats.includes(catUpper as AuditRecord['category'])
    ? (catUpper as AuditRecord['category'])
    : 'POLICY';

  return {
    id: String(raw.id),
    timestamp: raw.created_at || new Date().toISOString(),
    actor: raw.actor_email || (raw.actor_user_id ? `user-${raw.actor_user_id}` : 'system.daemon'),
    actorIp: raw.actor_ip || '127.0.0.1',
    action: raw.action,
    category,
    targetResource: raw.resource_id ? `${raw.resource_type} #${raw.resource_id}` : raw.resource_type,
    outcome,
    details: parsedDetails,
  };
}

class DLPService {
  private axiosInstance: AxiosInstance;
  private backendUrl: string;
  private useLiveBackend: boolean = false;

  constructor() {
    this.backendUrl =
      import.meta.env.VITE_API_BASE_URL ||
      loadFromStorage(STORAGE_KEYS.BACKEND_URL, 'http://localhost:8000');
    this.axiosInstance = this.createAxiosInstance(this.backendUrl);

    if (!localStorage.getItem(STORAGE_KEYS.ENDPOINTS)) {
      saveToStorage(STORAGE_KEYS.ENDPOINTS, initialEndpoints);
      saveToStorage(STORAGE_KEYS.POLICIES, initialPolicies);
      saveToStorage(STORAGE_KEYS.EVENTS, initialEvents);
      saveToStorage(STORAGE_KEYS.ALERTS, initialAlerts);
      saveToStorage(STORAGE_KEYS.INCIDENTS, initialIncidents);
      saveToStorage(STORAGE_KEYS.USERS, initialUsers);
      saveToStorage(STORAGE_KEYS.AUDIT_LOGS, initialAuditLogs);
    }
  }

  private createAxiosInstance(baseURL: string): AxiosInstance {
    const instance = axios.create({
      baseURL,
      timeout: 5000,
      headers: {
        'Content-Type': 'application/json',
      },
    });

    instance.interceptors.request.use((config) => {
      const token = this.getAuthToken();
      if (token) {
        config.headers = config.headers || {};
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });

    instance.interceptors.response.use(
      (response) => response,
      (error) => {
        if (error?.response?.status === 401) {
          this.clearAuthToken();
        }
        return Promise.reject(error);
      }
    );

    return instance;
  }

  public getAuthToken(): string | null {
    try {
      return localStorage.getItem(STORAGE_KEYS.ACCESS_TOKEN);
    } catch {
      return null;
    }
  }

  public setAuthToken(token: string): void {
    try {
      localStorage.setItem(STORAGE_KEYS.ACCESS_TOKEN, token);
    } catch {
      // ignore storage failure
    }
  }

  public clearAuthToken(): void {
    try {
      localStorage.removeItem(STORAGE_KEYS.ACCESS_TOKEN);
    } catch {
      // ignore
    }
  }

  public hasLiveSession(): boolean {
    return this.useLiveBackend && Boolean(this.getAuthToken());
  }

  public setBackendUrl(url: string) {
    this.backendUrl = url;
    saveToStorage(STORAGE_KEYS.BACKEND_URL, url);
    this.axiosInstance = this.createAxiosInstance(url);
  }

  public getBackendUrl(): string {
    return this.backendUrl;
  }

  public async checkBackendHealth(): Promise<{ connected: boolean; version?: string; latencyMs: number }> {
    const start = performance.now();
    try {
      const res = await this.axiosInstance.get('/health', { timeout: 2500 });
      const latency = Math.round(performance.now() - start);
      this.useLiveBackend = true;
      return { connected: true, version: res.data?.version || '0.2.0', latencyMs: latency };
    } catch {
      this.useLiveBackend = false;
      return { connected: false, latencyMs: 0 };
    }
  }

  public isConnectedToLive(): boolean {
    return this.useLiveBackend;
  }

  // --- Authentication ---
  public async loginWithPassword(
    emailOrUsername: string,
    password: string
  ): Promise<{ live: boolean; user?: UserAccount; organizationName?: string }> {
    try {
      const payload = emailOrUsername.includes('@')
        ? { email: emailOrUsername.trim(), password }
        : { username: emailOrUsername.trim(), password };
      const res = await this.axiosInstance.post('/auth/login', payload, { timeout: 4000 });
      this.useLiveBackend = true;
      this.setAuthToken(res.data.access_token);
      const orgName = res.data.organization_name || 'ZPlus Cybersecure HQ';
      const user = res.data.user ? mapBackendUser(res.data.user, orgName) : undefined;
      return { live: true, user, organizationName: orgName };
    } catch (err: any) {
      if (err?.response?.status === 401 || err?.response?.status === 403) {
        throw new Error(err.response?.data?.detail || 'Invalid credentials');
      }
      this.useLiveBackend = false;
      return { live: false };
    }
  }

  public async fetchCurrentUser(): Promise<UserAccount | null> {
    if (!this.getAuthToken()) return null;
    try {
      const res = await this.axiosInstance.get('/auth/me');
      this.useLiveBackend = true;
      return mapBackendUser(res.data);
    } catch {
      return null;
    }
  }

  // --- Audit Logger ---
  public async logAudit(record: Omit<AuditRecord, 'id' | 'timestamp'>): Promise<AuditRecord> {
    const logs = loadFromStorage<AuditRecord[]>(STORAGE_KEYS.AUDIT_LOGS, initialAuditLogs);
    const newRecord: AuditRecord = {
      ...record,
      id: `aud-${Date.now().toString(36)}`,
      timestamp: new Date().toISOString(),
    };
    logs.unshift(newRecord);
    saveToStorage(STORAGE_KEYS.AUDIT_LOGS, logs);
    return newRecord;
  }

  // --- Dashboard Metrics ---
  public async getDashboardMetrics(): Promise<DashboardMetrics> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/dashboard/metrics');
        const d = res.data;
        return {
          totalEndpoints: d.total_endpoints,
          endpointsOnline: d.endpoints_online,
          endpointsOffline: d.endpoints_offline,
          endpointsUnhealthy: d.endpoints_unhealthy,
          endpointsPending: d.endpoints_pending,
          eventsToday: d.events_today,
          policyViolationsToday: d.policy_violations_today,
          openCriticalAlerts: d.open_critical_alerts,
          openHighAlerts: d.open_high_alerts,
          openIncidents: d.open_incidents,
          verifiedEnforcementRate: d.verified_enforcement_rate,
          lastUpdatedAt: d.last_updated_at,
        };
      } catch (err) {
        console.warn('Backend metrics fetch failed, computing locally', err);
      }
    }

    const endpoints = await this.getEndpoints();
    const alerts = await this.getAlerts();
    const incidents = await this.getIncidents();
    const events = await this.getEvents();

    const onlineCount = endpoints.filter(e => e.status === 'online').length;
    const offlineCount = endpoints.filter(e => e.status === 'offline').length;
    const unhealthyCount = endpoints.filter(e => e.status === 'unhealthy').length;
    const pendingCount = endpoints.filter(e => e.status === 'pending').length;
    const activeEnforced = endpoints.filter(e => e.enforcementStatus === 'active').length;

    const criticalAlerts = alerts.filter(a => a.severity === 'critical' && a.status !== 'resolved').length;
    const highAlerts = alerts.filter(a => a.severity === 'high' && a.status !== 'resolved').length;
    const openIncidents = incidents.filter(i => i.status !== 'closed').length;
    const violationsToday = events.filter(e => e.policyDecision === 'blocked' || e.policyDecision === 'alerted').length;

    return {
      totalEndpoints: endpoints.length,
      endpointsOnline: onlineCount,
      endpointsOffline: offlineCount,
      endpointsUnhealthy: unhealthyCount,
      endpointsPending: pendingCount,
      eventsToday: events.length,
      policyViolationsToday: violationsToday,
      openCriticalAlerts: criticalAlerts,
      openHighAlerts: highAlerts,
      openIncidents: openIncidents,
      verifiedEnforcementRate: endpoints.length ? Math.round((activeEnforced / endpoints.length) * 1000) / 10 : 85.7,
      lastUpdatedAt: new Date().toISOString(),
    };
  }

  // --- Endpoints ---
  public async getEndpoints(): Promise<Endpoint[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/endpoints');
        return Array.isArray(res.data) ? res.data.map(mapBackendEndpoint) : [];
      } catch (err) {
        console.warn('Backend endpoint fetch failed, using local store', err);
      }
    }
    return loadFromStorage<Endpoint[]>(STORAGE_KEYS.ENDPOINTS, initialEndpoints);
  }

  public async getEndpointById(id: string): Promise<Endpoint | undefined> {
    const endpoints = await this.getEndpoints();
    return endpoints.find(e => e.id === id);
  }

  public async registerEndpoint(data: Partial<Endpoint>): Promise<Endpoint> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.post('/endpoints', {
        hostname: data.hostname,
        assigned_user: data.assignedUser,
        operating_system: data.os,
        ip_address: data.ipAddress,
      });
      return mapBackendEndpoint(res.data.endpoint);
    }

    const endpoints = await this.getEndpoints();
    const newEndpoint: Endpoint = {
      id: `ep-${Date.now().toString(36)}`,
      hostname: data.hostname || 'NEW-WIN11-WORKSTATION',
      deviceId: `DEV-${Math.floor(1000 + Math.random() * 9000)}-ZPLUS`,
      assignedUser: data.assignedUser || 'unassigned@zplus.io',
      os: data.os || 'Windows 11 Enterprise (23H2)',
      agentVersion: '2.4.12',
      status: 'pending',
      lastCheckIn: new Date().toISOString(),
      enforcementStatus: 'inactive',
      enforcementVerifiedAt: 'Pending Verification',
      ipAddress: data.ipAddress || '10.240.40.11',
      macAddress: 'BC:D0:74:' + Array.from({ length: 3 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0').toUpperCase()).join(':'),
      usbDeviceControlEnforced: false,
      appliedPoliciesCount: 0,
      policySyncVersion: 'Pending Initial Sync',
      healthMetrics: { cpuUsage: 12, memoryUsage: 35, diskSpace: 50, agentUptime: '0d 0h 1m' },
      diagnostics: {
        lastSyncStatus: 'Awaiting admin authorization and initial security policy deployment',
        kernelDriverLoaded: true,
        tamperProtection: true,
      },
    };

    endpoints.unshift(newEndpoint);
    saveToStorage(STORAGE_KEYS.ENDPOINTS, endpoints);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'ENDPOINT_REGISTER',
      category: 'ENDPOINT',
      targetResource: `${newEndpoint.hostname} (${newEndpoint.deviceId})`,
      outcome: 'SUCCESS',
      details: { newEndpoint },
    });
    return newEndpoint;
  }

  public async revokeEndpoint(id: string): Promise<void> {
    if (this.hasLiveSession()) {
      await this.axiosInstance.delete(`/endpoints/${id}`);
      return;
    }

    let endpoints = await this.getEndpoints();
    const target = endpoints.find(e => e.id === id);
    endpoints = endpoints.filter(e => e.id !== id);
    saveToStorage(STORAGE_KEYS.ENDPOINTS, endpoints);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'ENDPOINT_REVOKE',
      category: 'ENDPOINT',
      targetResource: target ? `${target.hostname} (${target.deviceId})` : id,
      outcome: 'SUCCESS',
      details: { revokedEndpointId: id },
    });
  }

  public async pushPolicySyncToEndpoint(id: string): Promise<Endpoint> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.post(`/endpoints/${id}/sync`);
      return mapBackendEndpoint(res.data);
    }

    const endpoints = await this.getEndpoints();
    const endpoint = endpoints.find(e => e.id === id);
    if (!endpoint) throw new Error('Endpoint not found');

    endpoint.enforcementStatus = 'active';
    endpoint.enforcementVerifiedAt = new Date().toISOString();
    endpoint.usbDeviceControlEnforced = true;
    endpoint.policySyncVersion = 'v4.8.1 (Verified)';
    endpoint.status = 'online';
    endpoint.lastCheckIn = new Date().toISOString();
    endpoint.diagnostics.lastSyncStatus = 'Verified kernel mini-filter synchronized and active';

    saveToStorage(STORAGE_KEYS.ENDPOINTS, endpoints);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'ENDPOINT_SYNC_POLICIES',
      category: 'ENDPOINT',
      targetResource: `${endpoint.hostname}`,
      outcome: 'SUCCESS',
      details: { syncVersion: endpoint.policySyncVersion },
    });
    return endpoint;
  }

  // --- Policies ---
  public async getPolicies(): Promise<DLPPolicy[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/policies');
        return Array.isArray(res.data) ? res.data.map(mapBackendPolicy) : [];
      } catch (err) {
        console.warn('Backend policy fetch failed, using local store', err);
      }
    }
    return loadFromStorage<DLPPolicy[]>(STORAGE_KEYS.POLICIES, initialPolicies);
  }

  public async getPolicyById(id: string): Promise<DLPPolicy | undefined> {
    const policies = await this.getPolicies();
    return policies.find(p => p.id === id);
  }

  public async savePolicy(policy: Partial<DLPPolicy>): Promise<DLPPolicy> {
    if (this.hasLiveSession()) {
      const classifications = policy.dataClassifications || ['CONFIDENTIAL_PII'];
      const payload = {
        name: policy.name || 'Untitled DLP Policy',
        description: policy.description || '',
        category: policy.category || 'data_protection',
        data_classification: classifications[0] || 'CONFIDENTIAL_PII',
        data_classifications: classifications,
        destination_type: policy.destination || 'removable_usb',
        action: policy.action || 'block',
        severity: policy.severity || 'high',
        priority: policy.priority ?? 1,
        is_enabled: policy.enabled ?? true,
        scope: policy.scope || { type: 'organization', targets: ['All Endpoints'] },
        detection_criteria: policy.detectionCriteria || { patterns: [], keywords: [], fileExtensions: [] },
        exceptions: policy.exceptions || { usbVendorIds: [], usbSerialNumbers: [], userWhitelist: [] },
      };

      const res = policy.id
        ? await this.axiosInstance.patch(`/policies/${policy.id}`, payload)
        : await this.axiosInstance.post('/policies', payload);
      return mapBackendPolicy(res.data);
    }

    const policies = await this.getPolicies();
    if (policy.id) {
      const index = policies.findIndex(p => p.id === policy.id);
      if (index === -1) throw new Error('Policy not found');
      const updated: DLPPolicy = {
        ...policies[index],
        ...policy,
        version: policies[index].version + 1,
        modifiedAt: new Date().toISOString(),
        modifiedBy: 'current.user@zplus.io (Security Admin)',
      };
      policies[index] = updated;
      saveToStorage(STORAGE_KEYS.POLICIES, policies);
      await this.logAudit({
        actor: 'current.user@zplus.io',
        actorIp: '127.0.0.1',
        action: 'POLICY_UPDATE',
        category: 'POLICY',
        targetResource: `${updated.name} (${updated.id})`,
        outcome: 'SUCCESS',
        details: { version: updated.version, changes: policy },
      });
      return updated;
    } else {
      const newPolicy: DLPPolicy = {
        id: `pol-${Date.now().toString(36)}`,
        name: policy.name || 'Untitled DLP Policy',
        description: policy.description || '',
        category: policy.category || 'data_protection',
        dataClassifications: policy.dataClassifications || ['CONFIDENTIAL_PII'],
        destination: policy.destination || 'removable_usb',
        action: policy.action || 'block',
        severity: policy.severity || 'high',
        priority: policy.priority || policies.length + 1,
        enabled: policy.enabled ?? true,
        scope: policy.scope || { type: 'organization', targets: ['All Endpoints'] },
        detectionCriteria: policy.detectionCriteria || { patterns: [], keywords: [], fileExtensions: [] },
        exceptions: policy.exceptions || { usbVendorIds: [], usbSerialNumbers: [], userWhitelist: [] },
        syncStatus: { totalEndpoints: 7, syncedEndpoints: 7, lastSyncedAt: new Date().toISOString() },
        modifiedAt: new Date().toISOString(),
        modifiedBy: 'current.user@zplus.io',
        version: 1,
      };
      policies.push(newPolicy);
      saveToStorage(STORAGE_KEYS.POLICIES, policies);
      await this.logAudit({
        actor: 'current.user@zplus.io',
        actorIp: '127.0.0.1',
        action: 'POLICY_CREATE',
        category: 'POLICY',
        targetResource: `${newPolicy.name} (${newPolicy.id})`,
        outcome: 'SUCCESS',
        details: { newPolicy },
      });
      return newPolicy;
    }
  }

  public async togglePolicy(id: string, enabled: boolean): Promise<DLPPolicy> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.patch(`/policies/${id}`, { is_enabled: enabled });
      return mapBackendPolicy(res.data);
    }

    const policies = await this.getPolicies();
    const policy = policies.find(p => p.id === id);
    if (!policy) throw new Error('Policy not found');
    policy.enabled = enabled;
    policy.modifiedAt = new Date().toISOString();
    saveToStorage(STORAGE_KEYS.POLICIES, policies);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: enabled ? 'POLICY_ENABLE' : 'POLICY_DISABLE',
      category: 'POLICY',
      targetResource: `${policy.name} (${policy.id})`,
      outcome: 'SUCCESS',
      details: { enabled },
    });
    return policy;
  }

  public async deletePolicy(id: string): Promise<void> {
    if (this.hasLiveSession()) {
      await this.axiosInstance.delete(`/policies/${id}?hard=true`);
      return;
    }

    let policies = await this.getPolicies();
    const policy = policies.find(p => p.id === id);
    policies = policies.filter(p => p.id !== id);
    saveToStorage(STORAGE_KEYS.POLICIES, policies);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'POLICY_DELETE',
      category: 'POLICY',
      targetResource: policy ? `${policy.name} (${policy.id})` : id,
      outcome: 'SUCCESS',
      details: { deletedPolicyId: id },
    });
  }

  public testPolicyRules(
    sampleContent: string,
    filename: string,
    _destination: string,
    policyCriteria: DLPPolicy['detectionCriteria']
  ): { matched: boolean; matchedPatterns: string[]; matchedKeywords: string[]; matchedExtension: boolean; simulatedDecision: string } {
    const matchedPatterns: string[] = [];
    const matchedKeywords: string[] = [];
    let matchedExtension = false;

    for (const kw of policyCriteria.keywords) {
      if (kw && sampleContent.toLowerCase().includes(kw.toLowerCase())) {
        matchedKeywords.push(kw);
      }
    }

    if (policyCriteria.patterns.some(p => p.toLowerCase().includes('credit') || p.toLowerCase().includes('card'))) {
      const ccRegex = /\b(?:\d{4}[ -]?){3}\d{4}\b/;
      if (ccRegex.test(sampleContent)) matchedPatterns.push('CreditCardRegex (Luhn Candidate)');
    }
    if (policyCriteria.patterns.some(p => p.toLowerCase().includes('ssn') || p.toLowerCase().includes('social'))) {
      const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/;
      if (ssnRegex.test(sampleContent)) matchedPatterns.push('SSNRegex (Standard US SSN)');
    }
    if (policyCriteria.patterns.some(p => p.toLowerCase().includes('key') || p.toLowerCase().includes('pem'))) {
      if (sampleContent.includes('BEGIN RSA PRIVATE KEY') || sampleContent.includes('SECRET_KEY') || sampleContent.includes('AKIA')) {
        matchedPatterns.push('PrivateAPIKeyPattern');
      }
    }

    const ext = filename.slice(filename.lastIndexOf('.')).toLowerCase();
    if (policyCriteria.fileExtensions.includes('*') || policyCriteria.fileExtensions.map(e => e.toLowerCase()).includes(ext)) {
      matchedExtension = true;
    }

    const matched = matchedPatterns.length > 0 || matchedKeywords.length > 0 || (matchedExtension && policyCriteria.fileExtensions.length > 0);

    return {
      matched,
      matchedPatterns,
      matchedKeywords,
      matchedExtension,
      simulatedDecision: matched ? 'MATCH: Policy violation detected -> Action enforced' : 'NO_MATCH: File passed inspection',
    };
  }

  // --- Events ---
  public async getEvents(): Promise<DLPEvent[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/events?limit=200');
        const items = Array.isArray(res.data) ? res.data : res.data?.items || [];
        return items.map(mapBackendEvent);
      } catch (err) {
        console.warn('Backend event fetch failed, using local store', err);
      }
    }
    return loadFromStorage<DLPEvent[]>(STORAGE_KEYS.EVENTS, initialEvents);
  }

  public async getEventById(id: string): Promise<DLPEvent | undefined> {
    const events = await this.getEvents();
    return events.find(e => e.id === id);
  }

  // --- Alerts ---
  public async getAlerts(): Promise<DLPAlert[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/alerts?limit=200');
        return Array.isArray(res.data) ? res.data.map(mapBackendAlert) : [];
      } catch (err) {
        console.warn('Backend alert fetch failed, using local store', err);
      }
    }
    return loadFromStorage<DLPAlert[]>(STORAGE_KEYS.ALERTS, initialAlerts);
  }

  public async getAlertById(id: string): Promise<DLPAlert | undefined> {
    const alerts = await this.getAlerts();
    return alerts.find(a => a.id === id);
  }

  public async updateAlertStatus(
    id: string,
    status: DLPAlert['status'],
    resolutionNotes?: string,
    assignedTo?: string
  ): Promise<DLPAlert> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.patch(`/alerts/${id}`, {
        status,
        resolution_notes: resolutionNotes,
        assigned_to: assignedTo,
      });
      return mapBackendAlert(res.data);
    }

    const alerts = await this.getAlerts();
    const alert = alerts.find(a => a.id === id);
    if (!alert) throw new Error('Alert not found');

    alert.status = status;
    if (resolutionNotes) alert.resolutionNotes = resolutionNotes;
    if (assignedTo) alert.assignedTo = assignedTo;
    if (status === 'resolved' || status === 'false_positive') {
      alert.resolvedAt = new Date().toISOString();
      alert.resolvedBy = 'current.user@zplus.io';
    }

    saveToStorage(STORAGE_KEYS.ALERTS, alerts);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'ALERT_STATUS_UPDATE',
      category: 'ALERT',
      targetResource: `${alert.id} (${alert.title})`,
      outcome: 'SUCCESS',
      details: { status, resolutionNotes, assignedTo },
    });
    return alert;
  }

  // --- Incidents ---
  public async getIncidents(): Promise<DLPIncident[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/incidents?limit=200');
        return Array.isArray(res.data) ? res.data.map(mapBackendIncident) : [];
      } catch (err) {
        console.warn('Backend incident fetch failed, using local store', err);
      }
    }
    return loadFromStorage<DLPIncident[]>(STORAGE_KEYS.INCIDENTS, initialIncidents);
  }

  public async getIncidentById(id: string): Promise<DLPIncident | undefined> {
    const incidents = await this.getIncidents();
    return incidents.find(i => i.id === id);
  }

  public async createIncident(data: {
    title: string;
    priority: DLPIncident['priority'];
    summary: string;
    linkedAlertIds: string[];
    affectedEndpoints: string[];
    affectedUsers: string[];
  }): Promise<DLPIncident> {
    if (this.hasLiveSession()) {
      const numericAlerts = data.linkedAlertIds
        .map(id => Number(id))
        .filter(n => Number.isFinite(n) && n > 0);
      const res = await this.axiosInstance.post('/incidents', {
        alert_id: numericAlerts[0] || null,
        title: data.title,
        priority: data.priority,
        description: data.summary,
        linked_alert_ids: numericAlerts,
        affected_endpoints: data.affectedEndpoints,
        affected_users: data.affectedUsers,
      });
      return mapBackendIncident(res.data);
    }

    const incidents = await this.getIncidents();
    const newIncident: DLPIncident = {
      id: `inc-${Date.now().toString(36)}`,
      title: data.title,
      priority: data.priority,
      status: 'open',
      owner: 'current.user@zplus.io (Lead Responder)',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      affectedEndpoints: data.affectedEndpoints,
      affectedUsers: data.affectedUsers,
      linkedAlertIds: data.linkedAlertIds,
      linkedEventIds: [],
      summary: data.summary,
      timeline: [
        {
          timestamp: new Date().toISOString(),
          author: 'current.user@zplus.io',
          action: 'Incident Created',
          notes: data.summary,
        },
      ],
    };

    incidents.unshift(newIncident);
    saveToStorage(STORAGE_KEYS.INCIDENTS, incidents);

    const alerts = await this.getAlerts();
    for (const altId of data.linkedAlertIds) {
      const alt = alerts.find(a => a.id === altId);
      if (alt) alt.incidentId = newIncident.id;
    }
    saveToStorage(STORAGE_KEYS.ALERTS, alerts);

    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'INCIDENT_CREATE',
      category: 'INCIDENT',
      targetResource: `${newIncident.id} (${newIncident.title})`,
      outcome: 'SUCCESS',
      details: { newIncident },
    });
    return newIncident;
  }

  public async addIncidentTimelineEntry(
    id: string,
    action: string,
    notes?: string,
    verifiedAction?: boolean
  ): Promise<DLPIncident> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.post(`/incidents/${id}/timeline`, {
        action,
        notes,
        verified_action: verifiedAction,
      });
      return mapBackendIncident(res.data);
    }

    const incidents = await this.getIncidents();
    const inc = incidents.find(i => i.id === id);
    if (!inc) throw new Error('Incident not found');

    inc.timeline.push({
      timestamp: new Date().toISOString(),
      author: 'current.user@zplus.io',
      action,
      notes,
      verifiedAction,
    });
    inc.updatedAt = new Date().toISOString();

    saveToStorage(STORAGE_KEYS.INCIDENTS, incidents);
    return inc;
  }

  public async updateIncidentStatus(
    id: string,
    status: DLPIncident['status'],
    closureReason?: string
  ): Promise<DLPIncident> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.patch(`/incidents/${id}`, {
        status,
        closure_reason: closureReason,
      });
      return mapBackendIncident(res.data);
    }

    const incidents = await this.getIncidents();
    const inc = incidents.find(i => i.id === id);
    if (!inc) throw new Error('Incident not found');

    inc.status = status;
    if (closureReason) inc.closureReason = closureReason;
    inc.updatedAt = new Date().toISOString();

    inc.timeline.push({
      timestamp: new Date().toISOString(),
      author: 'current.user@zplus.io',
      action: `Status Changed to ${status.toUpperCase()}`,
      notes: closureReason ? `Reason: ${closureReason}` : undefined,
    });

    saveToStorage(STORAGE_KEYS.INCIDENTS, incidents);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'INCIDENT_STATUS_CHANGE',
      category: 'INCIDENT',
      targetResource: `${inc.id} (${inc.title})`,
      outcome: 'SUCCESS',
      details: { status, closureReason },
    });
    return inc;
  }

  public async recordContainment(
    id: string,
    containmentAction: { type: string; verifiedOnEndpoint: boolean; resultSummary: string }
  ): Promise<DLPIncident> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.post(`/incidents/${id}/containment`, {
        type: containmentAction.type,
        verified_on_endpoint: containmentAction.verifiedOnEndpoint,
        result_summary: containmentAction.resultSummary,
      });
      return mapBackendIncident(res.data);
    }

    const incidents = await this.getIncidents();
    const inc = incidents.find(i => i.id === id);
    if (!inc) throw new Error('Incident not found');

    inc.containmentAction = {
      type: containmentAction.type,
      executedAt: new Date().toISOString(),
      verifiedOnEndpoint: containmentAction.verifiedOnEndpoint,
      resultSummary: containmentAction.resultSummary,
    };
    inc.status = 'contained';
    inc.updatedAt = new Date().toISOString();

    inc.timeline.push({
      timestamp: new Date().toISOString(),
      author: 'Endpoint Agent & SOC Responder',
      action: `Containment Executed: ${containmentAction.type}`,
      notes: containmentAction.resultSummary,
      verifiedAction: containmentAction.verifiedOnEndpoint,
    });

    saveToStorage(STORAGE_KEYS.INCIDENTS, incidents);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'INCIDENT_CONTAINMENT_VERIFIED',
      category: 'INCIDENT',
      targetResource: `${inc.id}`,
      outcome: 'SUCCESS',
      details: containmentAction,
    });
    return inc;
  }

  // --- Users & Roles ---
  public async getUsers(): Promise<UserAccount[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/users');
        return Array.isArray(res.data) ? res.data.map((u: any) => mapBackendUser(u)) : [];
      } catch (err) {
        console.warn('Backend users fetch failed, using local store', err);
      }
    }
    return loadFromStorage<UserAccount[]>(STORAGE_KEYS.USERS, initialUsers);
  }

  public async inviteUser(data: { name: string; email: string; role: UserAccount['role'] }): Promise<UserAccount> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.post('/users', {
        full_name: data.name,
        email: data.email,
        role: data.role,
      });
      return mapBackendUser(res.data);
    }

    const users = await this.getUsers();
    const newUser: UserAccount = {
      id: `usr-${Date.now().toString(36)}`,
      name: data.name,
      email: data.email,
      role: data.role,
      organizationId: 'org-zplus-corp',
      organizationName: 'ZPlus Cybersecure HQ',
      status: 'invited',
      mfaEnabled: false,
      lastLogin: 'Never',
    };
    users.push(newUser);
    saveToStorage(STORAGE_KEYS.USERS, users);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'USER_INVITE',
      category: 'USER',
      targetResource: `${newUser.name} (${newUser.email})`,
      outcome: 'SUCCESS',
      details: { role: newUser.role },
    });
    return newUser;
  }

  public async updateUserRole(id: string, role: UserAccount['role']): Promise<UserAccount> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.patch(`/users/${id}/role`, { role });
      return mapBackendUser(res.data);
    }

    const users = await this.getUsers();
    const user = users.find(u => u.id === id);
    if (!user) throw new Error('User not found');
    const oldRole = user.role;
    user.role = role;
    saveToStorage(STORAGE_KEYS.USERS, users);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: 'USER_ROLE_CHANGE',
      category: 'USER',
      targetResource: `${user.name} (${user.email})`,
      outcome: 'SUCCESS',
      details: { oldRole, newRole: role },
    });
    return user;
  }

  public async toggleUserStatus(id: string): Promise<UserAccount> {
    if (this.hasLiveSession()) {
      const res = await this.axiosInstance.patch(`/users/${id}/toggle-status`);
      return mapBackendUser(res.data);
    }

    const users = await this.getUsers();
    const user = users.find(u => u.id === id);
    if (!user) throw new Error('User not found');
    user.status = user.status === 'active' ? 'suspended' : 'active';
    saveToStorage(STORAGE_KEYS.USERS, users);
    await this.logAudit({
      actor: 'current.user@zplus.io',
      actorIp: '127.0.0.1',
      action: user.status === 'active' ? 'USER_ACTIVATE' : 'USER_SUSPEND',
      category: 'USER',
      targetResource: `${user.name} (${user.email})`,
      outcome: 'SUCCESS',
      details: { status: user.status },
    });
    return user;
  }

  // --- Audit Logs ---
  public async getAuditLogs(): Promise<AuditRecord[]> {
    if (this.hasLiveSession()) {
      try {
        const res = await this.axiosInstance.get('/audit-logs?limit=200');
        return Array.isArray(res.data) ? res.data.map(mapBackendAuditLog) : [];
      } catch (err) {
        console.warn('Backend audit log fetch failed, using local store', err);
      }
    }
    return loadFromStorage<AuditRecord[]>(STORAGE_KEYS.AUDIT_LOGS, initialAuditLogs);
  }

  // --- Reset to Demo Data ---
  public resetToDefaults(): void {
    const token = this.getAuthToken();
    localStorage.clear();
    if (token) this.setAuthToken(token);
    saveToStorage(STORAGE_KEYS.ENDPOINTS, initialEndpoints);
    saveToStorage(STORAGE_KEYS.POLICIES, initialPolicies);
    saveToStorage(STORAGE_KEYS.EVENTS, initialEvents);
    saveToStorage(STORAGE_KEYS.ALERTS, initialAlerts);
    saveToStorage(STORAGE_KEYS.INCIDENTS, initialIncidents);
    saveToStorage(STORAGE_KEYS.USERS, initialUsers);
    saveToStorage(STORAGE_KEYS.AUDIT_LOGS, initialAuditLogs);
  }
}

export const apiService = new DLPService();
