export type EndpointStatus = 'online' | 'offline' | 'unhealthy' | 'pending';
export type EnforcementStatus = 'active' | 'inactive' | 'degraded' | 'unknown';

export interface Endpoint {
  id: string;
  hostname: string;
  deviceId: string;
  assignedUser: string;
  os: string;
  agentVersion: string;
  status: EndpointStatus;
  lastCheckIn: string;
  enforcementStatus: EnforcementStatus;
  enforcementVerifiedAt: string;
  ipAddress: string;
  macAddress: string;
  usbDeviceControlEnforced: boolean;
  appliedPoliciesCount: number;
  policySyncVersion: string;
  healthMetrics: {
    cpuUsage: number;
    memoryUsage: number;
    diskSpace: number;
    agentUptime: string;
  };
  diagnostics: {
    lastError?: string;
    lastSyncStatus: string;
    kernelDriverLoaded: boolean;
    tamperProtection: boolean;
  };
}

export type PolicyCategory = 'device_control' | 'data_protection' | 'network' | 'compliance';
export type DataClassification = 
  | 'CONFIDENTIAL_PII' 
  | 'PCI_FINANCIAL' 
  | 'HIPAA_HEALTH' 
  | 'SOURCE_CODE' 
  | 'INTELLECTUAL_PROPERTY' 
  | 'UNCLASSIFIED';

export type DestinationChannel = 
  | 'removable_usb' 
  | 'browser_upload' 
  | 'cloud_storage' 
  | 'network_share' 
  | 'print' 
  | 'clipboard';

export type PolicyAction = 'block' | 'alert' | 'allow';
export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface DLPPolicy {
  id: string;
  name: string;
  description: string;
  category: PolicyCategory;
  dataClassifications: DataClassification[];
  destination: DestinationChannel;
  action: PolicyAction;
  severity: SeverityLevel;
  priority: number;
  enabled: boolean;
  scope: {
    type: 'organization' | 'department' | 'user' | 'endpoint';
    targets: string[];
  };
  detectionCriteria: {
    patterns: string[];
    keywords: string[];
    fileExtensions: string[];
    maxFileSizeMb?: number;
  };
  exceptions: {
    usbVendorIds: string[];
    usbSerialNumbers: string[];
    userWhitelist: string[];
    expiryDate?: string;
  };
  syncStatus: {
    totalEndpoints: number;
    syncedEndpoints: number;
    lastSyncedAt: string;
  };
  modifiedAt: string;
  modifiedBy: string;
  version: number;
}

export type EventType = 
  | 'USB_STORAGE_CONNECT' 
  | 'USB_FILE_WRITE' 
  | 'CLIPBOARD_COPY' 
  | 'FILE_TRANSFER' 
  | 'PRINT_JOB' 
  | 'BROWSER_UPLOAD' 
  | 'CLOUD_SYNC';

export interface DLPEvent {
  id: string;
  timestamp: string;
  endpointId: string;
  hostname: string;
  username: string;
  eventType: EventType;
  source: string;
  destination: string;
  dataClassification: DataClassification;
  policyDecision: 'blocked' | 'alerted' | 'allowed';
  matchedPolicyId?: string;
  matchedPolicyName?: string;
  matchedRuleId?: string;
  decisionReason: string;
  decisionEvidence: {
    matchedPattern?: string;
    sampleSnippet?: string;
    fileSizeBytes?: number;
    fileHash?: string;
    usbDeviceDetails?: {
      vid: string;
      pid: string;
      serial: string;
      vendor: string;
    };
  };
  riskScore: number;
  riskFactors: {
    factor: string;
    score: number;
  }[];
  alertId?: string;
  incidentId?: string;
  collectionStatus: 'verified' | 'delayed' | 'raw';
}

export type AlertStatus = 'new' | 'in_review' | 'triaged' | 'resolved' | 'false_positive';

export interface DLPAlert {
  id: string;
  title: string;
  severity: SeverityLevel;
  riskScore: number;
  endpointId: string;
  hostname: string;
  username: string;
  matchedPolicyId: string;
  matchedPolicyName: string;
  timestamp: string;
  status: AlertStatus;
  assignedTo?: string;
  incidentId?: string;
  evidenceCount: number;
  description: string;
  recommendation: string;
  resolutionNotes?: string;
  resolvedAt?: string;
  resolvedBy?: string;
}

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'remediated' | 'closed';
export type IncidentPriority = 'P1 - Critical' | 'P2 - High' | 'P3 - Medium' | 'P4 - Low';

export interface DLPIncident {
  id: string;
  title: string;
  priority: IncidentPriority;
  status: IncidentStatus;
  owner: string;
  createdAt: string;
  updatedAt: string;
  affectedEndpoints: string[];
  affectedUsers: string[];
  linkedAlertIds: string[];
  linkedEventIds: string[];
  timeline: {
    timestamp: string;
    author: string;
    action: string;
    notes?: string;
    verifiedAction?: boolean;
  }[];
  containmentAction?: {
    type: string;
    executedAt: string;
    verifiedOnEndpoint: boolean;
    resultSummary: string;
  };
  summary: string;
  closureReason?: string;
}

export type UserRole = 
  | 'platform_admin' 
  | 'org_admin' 
  | 'soc_analyst' 
  | 'incident_responder' 
  | 'auditor' 
  | 'report_viewer';

export interface UserAccount {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  organizationId: string;
  organizationName: string;
  status: 'active' | 'suspended' | 'invited';
  mfaEnabled: boolean;
  lastLogin: string;
}

export interface AuditRecord {
  id: string;
  timestamp: string;
  actor: string;
  actorIp: string;
  action: string;
  category: 'AUTHENTICATION' | 'POLICY' | 'ENDPOINT' | 'ALERT' | 'INCIDENT' | 'USER' | 'SETTINGS' | 'EXPORT';
  targetResource: string;
  outcome: 'SUCCESS' | 'FAILED' | 'DENIED';
  details: Record<string, any>;
}

export interface DashboardMetrics {
  totalEndpoints: number;
  endpointsOnline: number;
  endpointsOffline: number;
  endpointsUnhealthy: number;
  endpointsPending: number;
  eventsToday: number;
  policyViolationsToday: number;
  openCriticalAlerts: number;
  openHighAlerts: number;
  openIncidents: number;
  verifiedEnforcementRate: number;
  lastUpdatedAt: string;
}

