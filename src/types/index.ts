// ==========================================
// CYBERSHARK DEFENSE - DOMAIN TYPE DEFINITIONS
// ==========================================

export type UserRole =
  | 'SUPER_ADMIN'
  | 'ORG_ADMIN'
  | 'SOC_MANAGER' | 'SECURITY_ADMINISTRATOR' | 'DETECTION_ENGINEER' | 'THREAT_HUNTER' | 'INCIDENT_RESPONDER'
  | 'SOC_LEAD'
  | 'SOC_ANALYST_L2'
  | 'SOC_ANALYST_L1'
  | 'L3_ANALYST'
  | 'L2_ANALYST'
  | 'L1_ANALYST'
  | 'AUDITOR'
  | 'READ_ONLY'
  | 'EMPLOYEE';

export type Permission = 
  | 'VIEW_ALERTS'
  | 'VIEW_LOGS'
  | 'BASIC_AI_QUERY'
  | 'CREATE_INCIDENTS'
  | 'INVESTIGATE_INCIDENTS'
  | 'ASSIGN_INCIDENTS'
  | 'THREAT_HUNTING'
  | 'SOAR_EXECUTE_ACTION'
  | 'SOAR_APPROVE_ACTION'
  | 'VIEW_AUDIT'
  | 'VIEW_PROVENANCE'
  | 'MANAGE_USERS'
  | 'MANAGE_POLICIES'
  | 'MANAGE_SETTINGS'
  | 'MANAGE_CONNECTORS'
  | 'MANAGE_FORWARDERS' | 'SOAR_REQUEST_ACTION' | 'REVIEW_ALERTS' | 'SEARCH' | 'VIEW_EVENTS' | 'EXPORT_EVENTS'
  | 'MANAGE_RULES' | 'APPROVE_RULES' | 'EXECUTE_PLAYBOOKS' | 'MANAGE_ORGANIZATIONS'
  | 'GENERATE_REPORTS';

export interface User {
  mfaEnabled?: boolean;
  orgId?: string;
  id: string;
  name: string;
  email: string;
  role: UserRole;
  avatarUrl?: string;
  permissions: Permission[];
  department: string;
  lastLogin: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'LOCKED';
}

export interface AuthSession {
  user: User;
  token: string;
  accessToken?: string;
  refreshToken?: string;
  expiresAt: string;
  refreshExpiresAt?: string;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type EventStatus = 'processed' | 'analyzed' | 'flagged' | 'correlated' | 'dropped';

export type EventSource = 
  | 'Windows' 
  | 'EDR' 
  | 'Linux/Syslog' 
  | 'Cloud' 
  | 'Firewall/IDS' 
  | 'Application' 
  | 'ActiveDirectory' 
  | 'Identity/IAM';

export interface SecurityEvent {
  id: string;
  timestamp: string;
  source: EventSource;
  eventType: string;
  severity: Severity;
  host: string;
  user: string;
  sourceIp: string;
  destinationIp: string;
  destinationPort?: number;
  protocol?: string;
  status: EventStatus;
  rawLog?: string;
  normalizedData?: Record<string, unknown>;
  evidenceId?: string;
  incidentId?: string;
  ruleName?: string;
  processName?: string;
  hashSha256?: string;
}

export interface Alert {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  source: EventSource;
  timestamp: string;
  assetId: string;
  assetHostname: string;
  mitreTactic: string;
  mitreTechnique: string;
  techniqueId: string;
  status: 'OPEN' | 'INVESTIGATING' | 'RESOLVED' | 'SUPPRESSED';
  confidenceScore: number;
  evidenceIds: string[];
  description: string;
}

export type IncidentStatus =
  | 'NEW'
  | 'TRIAGING'
  | 'IN_PROGRESS'
  | 'CONTAINED'
  | 'RESOLVED'
  | 'CLOSED'
  | 'ACTIVE'
  | 'TRIAGE'
  | 'CONTAINMENT'
  | 'ERADICATION';

export interface IncidentWorknote {
  id: string;
  author: string;
  authorRole: string;
  note: string;
  createdAt: string;
}

export interface IncidentTimelineEvent {
  id?: string;
  timestamp: string;
  title?: string;
  event?: string;
  stage?: string;
  description?: string;
  severity?: Severity;
  source?: string;
  evidenceId?: string;
  actor?: string;
  notes?: string;
  status?: 'confirmed' | 'suspected' | 'mitigated';
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  confidence: number;
  riskScore?: number;
  assignedAnalyst: string;
  createdAt: string;
  updatedAt: string;
  affectedAssetIds: string[];
  affectedAssetNames: string[];
  attackerIps: string[];
  mitreTechniques: string[];
  evidenceIds: string[];
  alertIds: string[];
  summary: string;
  timeline: IncidentTimelineEvent[];
  recommendedActionIds: string[];
  containmentStatus: string;
  soarActionId?: string;
  lifecyclePhase?: string;
  priority?: string;
  slaDueAt?: string | null;
  slaMinutes?: number;
  slaRemainingSeconds?: number | null;
  slaBreached?: boolean;
  closureClassification?: string | null;
  worknotes?: IncidentWorknote[];
}

export type AssetType = 'SERVER' | 'WORKSTATION' | 'FIREWALL' | 'CLOUD_INSTANCE' | 'DATABASE' | 'CONTAINER_HOST';
export type AssetLocation = 'DMZ' | 'INTERNAL_HQ' | 'AWS_US_EAST' | 'AZURE_EU_WEST' | 'BRANCH_OFFICE';

export interface NetworkPort {
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  state: 'OPEN' | 'FILTERED' | 'CLOSED';
}

export interface Asset {
  id: string;
  hostname: string;
  ip: string;
  macAddress: string;
  os: string;
  type: AssetType;
  location: AssetLocation;
  riskScore: number; // 0 - 100
  evidenceTrustScore: number; // 0 - 100
  lastSeen: string;
  lastScan: string;
  status: 'ONLINE' | 'WARNING' | 'OFFLINE' | 'ISOLATED';
  openPorts: NetworkPort[];
  activeServices: string[];
  vulnerabilityCount: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  incidentCount: number;
  tags: string[];
}

export interface Vulnerability {
  id: string;
  cveId: string;
  title: string;
  description: string;
  cvssScore: number;
  severity: Severity;
  exploitAvailable: boolean;
  firstSeen: string;
  status: 'UNPATCHED' | 'IN_REMEDIATION' | 'PATCHED' | 'ACCEPTED_RISK';
  affectedAssetIds: string[];
  affectedAssetNames: string[];
  mitreTechniques: string[];
  evidenceIds: string[];
  remediationPlan: string;
  aiAssessment: {
    riskSummary: string;
    confidence: number;
    exploitProbability: string;
    evidenceIds: string[];
  };
}

export interface ThreatIndicator {
  id: string;
  type: 'IP' | 'DOMAIN' | 'HASH_SHA256' | 'CVE' | 'MALWARE' | 'THREAT_ACTOR' | 'CAMPAIGN';
  value: string;
  name: string;
  threatActor?: string;
  campaign?: string;
  confidence: number;
  severity: Severity;
  firstSeen: string;
  lastSeen: string;
  description: string;
  relatedAssetIds: string[];
  relatedIncidentIds: string[];
  evidenceIds: string[];
  mitreTechniques: string[];
  iocCount: number;
  tags: string[];
}

export interface TrustDimensions {
  sourceAuthenticity: number;    // 0 - 100
  cryptographicIntegrity: number;// 0 - 100
  freshness: number;             // 0 - 100
  completeness: number;          // 0 - 100
  spatialRelevance: number;      // 0 - 100
  temporalRelevance: number;     // 0 - 100
  crossSourceAgreement: number;  // 0 - 100
  collectionReliability: number; // 0 - 100
  humanVerification: number;     // 0 - 100
}

export interface EvidenceItem {
  id: string; // e.g. EV-10234
  sourceIdentity: string;
  sourceType: EventSource | 'ThreatIntelFeed' | 'SensorProbe' | 'ForensicAgent';
  timestamp: string;
  spatialScope: string;
  temporalScope: string;
  contentHashSha256: string;
  version: number;
  collectionMethod: string;
  accessPolicy: string;
  provenanceHistory: Array<{
    step: string;
    actor: string;
    timestamp: string;
    signature: string;
  }>;
  crossSourceMatches: Array<{
    sourceName: string;
    matchScore: number;
    evidenceId: string;
  }>;
  trustScore: number; // 0 - 100
  trustDimensions: TrustDimensions;
  integrityVerified: boolean;
  associatedIncidents: string[];
  associatedAssets: string[];
  associatedUsers: string[];
  associatedThreats: string[];
  summary: string;
  rawPayloadSample: string;
  integrity_valid?: boolean;
  legalHold?: boolean;
  legalHoldReason?: string;
  chainOfCustody?: Array<{
    id: string;
    orgId?: string;
    evidenceId?: string;
    action: string;
    actor: string;
    actorRole?: string;
    previousCustodian?: string;
    newCustodian?: string;
    hashSha256?: string;
    verificationPassed?: boolean;
    notes?: string;
    timestamp: string;
  }>;
}

export interface EvidenceGraphNode {
  id: string;
  label: string;
  subLabel?: string;
  type: 
    | 'Asset' 
    | 'User' 
    | 'IP' 
    | 'Incident' 
    | 'CVE' 
    | 'Threat' 
    | 'Evidence' 
    | 'MITRE' 
    | 'AIDecision' 
    | 'SOARAction'
    | 'Parcel'
    | 'Policy'
    | 'ResearchDataset'
    | 'host'
    | 'user'
    | 'src_ip'
    | 'dst_ip'
    | 'process'
    | 'file'
    | 'cve'
    | 'mitre'
    | 'incident'
    | 'evidence';
  entityType?: string;
  entityKey?: string;
  severity?: Severity;
  riskScore?: number;
  trustScore?: number;
  csql_pivot_query?: string;
  metadata?: Record<string, unknown>;
  details?: Record<string, unknown>;
  x?: number;
  y?: number;
}

export interface EvidenceGraphLink {
  source: string;
  target: string;
  relationship: string;
  description?: string;
  evidenceId?: string;
  csql_pivot_query?: string;
  supportingEvidenceIds?: string[];
  confidence: number;
}

export interface EvidenceGraphData {
  nodes: EvidenceGraphNode[];
  links: EvidenceGraphLink[];
  edges?: EvidenceGraphLink[];
}

export interface MITRETechnique {
  id: string; // e.g. T1078.002
  name: string;
  tactic: string; // e.g. Credential Access
  description: string;
  relatedEventCount: number;
  relatedIncidentIds: string[];
  evidenceIds: string[];
  aiExplanation: string;
}

export interface AIInvestigationReport {
  id: string;
  query: string;
  timestamp: string;
  verdict: 'CRITICAL_THREAT' | 'HIGH_RISK' | 'SUSPICIOUS_ANOMALY' | 'BENIGN' | 'INSUFFICIENT_EVIDENCE';
  confidence: number | null; // 0 - 100
  summary: string;
  evidenceCoverage: number | null; // 0 - 100
  sourceReliability: number | null; // 0 - 100
  freshness: number | null; // 0 - 100
  crossSourceAgreement: number | null; // 0 - 100
  findings: string[];
  evidenceIds: string[];
  relatedAssetIds: string[];
  relatedIncidentIds: string[];
  mitreTechniques: string[];
  recommendations: Array<{
    id: string;
    title: string;
    priority: 'IMMEDIATE' | 'HIGH' | 'ROUTINE';
    description: string;
    actionablePlaybookId?: string;
    blastRadius: string;
  }>;
}

export type SOARStepType = 
  | 'COLLECT'
  | 'NORMALIZE'
  | 'DETECT'
  | 'CORRELATE'
  | 'VERIFY'
  | 'TRUST_SCORE'
  | 'INVESTIGATE'
  | 'AI_REASONING'
  | 'PRIORITIZE'
  | 'RESPONSE_PLAN'
  | 'POLICY_GATE'
  | 'SIMULATION'
  | 'HUMAN_APPROVAL'
  | 'EXECUTE'
  | 'VERIFY_OUTCOME'
  | 'AUDIT';

export interface SOARWorkflowStep {
  step: SOARStepType;
  label: string;
  status: 'COMPLETED' | 'IN_PROGRESS' | 'WAITING_APPROVAL' | 'PENDING' | 'FAILED';
  timestamp?: string;
  actor?: string;
  details?: string;
  evidenceId?: string;
}

export interface SOARActionRequest {
  id: string;
  title: string;
  actionType:
    | 'ISOLATE_ENDPOINT'
    | 'REVOKE_USER_SESSION'
    | 'BLOCK_IP_FIREWALL'
    | 'BLOCK_IP'
    | 'QUARANTINE_FILE'
    | 'ROLLBACK_CONFIG'
    | 'RESTART_AGENT'
    | 'RUN_FIM_SCAN';
  targetEntity: string;
  targetType: 'ENDPOINT' | 'USER' | 'NETWORK' | 'FILE';
  incidentId: string;
  aiConfidence: number;
  evidenceTrustScore: number;
  supportingEvidenceIds: string[];
  blastRadiusSummary: string;
  blastRadiusCount: number;
  policyRule: string;
  policyAllowed: boolean;
  simulationResult: {
    status: 'NO_DISRUPTION' | 'MINOR_IMPACT' | 'HIGH_IMPACT';
    description: string;
    affectedServices: string[];
  };
  approvalStatus: 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'DISPATCH_FAILED' | 'DISPATCHING' | 'EXECUTED' | 'VERIFIED' | 'ROLLED_BACK';
  requestedAt: string;
  approvedBy?: string;
  executedAt?: string;
  verificationDetails?: string;
  auditHash?: string;
  command?: string;
  arguments?: string[];
  targetAgentIds?: string[];
  dispatchMode?: string;
  expectedRollback?: string;
  ttlSeconds?: number;
  engine_connected?: boolean;
  engine_error?: string | null;
  activeResponse?: {
    command?: string;
    arguments?: string[];
    targetAgentIds?: string[];
    response?: Record<string, unknown>;
    [k: string]: unknown;
  };
  rollbackMetadata?: Record<string, unknown>;
  rollbackDetails?: string;
  rolledBackBy?: string;
  rolledBackAt?: string;
}

export interface Playbook {
  id: string;
  name: string;
  category: string;
  description: string;
  triggerCondition: string;
  investigationSteps: string[];
  conditions: string[];
  actions: string[];
  requiresApproval: boolean;
  approvalRoleRequired: UserRole;
  verificationCheck: string;
  rollbackMechanism: string;
  executionCount: number;
  avgDurationMinutes: number;
  status: 'ACTIVE' | 'DRAFT' | 'PAUSED';
}

export interface PolicyRule {
  id: string;
  code: string; // e.g. IR-004
  name: string;
  category: 'CONTAINMENT' | 'ACCESS_CONTROL' | 'DATA_PROTECTION' | 'NETWORK_ISOLATION';
  description: string;
  allowedActions: string[];
  forbiddenActions: string[];
  strictness: 'STRICT_BLOCK' | 'REQUIRE_L3_APPROVAL' | 'AUTO_ALLOWED';
  lastUpdated: string;
}

export interface PolicySimulationScenario {
  id: string;
  title: string;
  scenarioDescription: string;
  currentRiskScore: number;
  simulatedRiskScore: number;
  affectedAssetCount: number;
  potentialIncidentCount: number;
  evidenceConfidence: number;
  simulationAssumptions: string[];
  projectedThreatDetections: string[];
}

export interface AuditEntry {
  id: string;
  chainSeq?: number | null;
  timestamp: string;
  actor: string;
  actorRole: string;
  action: string;
  entityType: string;
  entityId: string;
  evidenceId: string;
  hashSha256: string;
  prevHashSha256?: string;
  status: 'VERIFIED' | 'SUCCESS' | 'FAILED' | 'REJECTED' | 'PENDING' | 'COMPROMISED' | 'TAMPERED_CHECK_PASSED' | 'TAMPERED' | string;
  chainValid?: boolean;
  traceId?: string;
  reason?: string;
  before?: Record<string, unknown> | null;
  after?: Record<string, unknown> | null;
  metadata?: Record<string, unknown>;
}

export interface ReportItem {
  id: string;
  title: string;
  type: 'EXECUTIVE' | 'TECHNICAL' | 'INCIDENT' | 'VULNERABILITY' | 'SECURITY_POSTURE';
  generatedAt: string;
  format: 'PDF' | 'JSON' | 'CSV';
  sizeBytes: number;
  generatedBy: string;
  status: 'READY' | 'GENERATING' | 'FAILED';
  summary: string;
}

export interface ConnectorHealth {
  id: string;
  name: EventSource;
  status: 'CONNECTED' | 'WARNING' | 'OFFLINE';
  eps: number;
  lagSeconds: number;
  eventsReceived: number;
  eventsProcessed: number;
  eventsFailed: number;
  lastEventTimestamp: string;
  version: string;
}

export interface DashboardMetrics {
  totalEvents: number;
  openIncidents: number;
  criticalIncidents: number;
  openIncidentsBySeverity?: Record<string, number>;
  criticalAlerts: number;
  monitoredAssets: number;
  healthyAssets?: number;
  onlineForwarders?: number;
  offlineForwarders?: number;
  totalForwarders?: number;
  eventsPerSecond: number;
  averageEvidenceTrust: number;
  activeThreatActors: number;
  pendingApprovals: number;
  topTriggeredRules?: Array<{ rule: string; count: number }>;
  topTargetedHosts?: Array<{ host: string; count: number }>;
  topTargetedUsers?: Array<{ user: string; count: number }>;
  mitreCoveredTechniquesCount?: number;
}

export type WSConnectionStatus = 'CONNECTING' | 'LIVE' | 'RECONNECTING' | 'OFFLINE';

export type WSMessageType = 
  | 'new_event' 
  | 'new_incident' 
  | 'new_alert' 
  | 'connector_status' 
  | 'scan_progress' 
  | 'automation_status' 
  | 'approval_required'
  | 'permissions_updated'
  | 'eps_pulse';

export interface WebSocketMessage {
  type: WSMessageType;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface NotificationItem {
  id: string;
  type: 'CRITICAL_INCIDENT' | 'NEW_VULNERABILITY' | 'CONNECTOR_OFFLINE' | 'AI_ANALYSIS_COMPLETE' | 'SOAR_APPROVAL_REQUIRED' | 'THREAT_INTEL_UPDATE';
  title: string;
  message: string;
  timestamp: string;
  severity: Severity;
  read: boolean;
  linkUrl: string;
}

export interface SearchResultItem {
  id: string;
  type: 'IP' | 'USER' | 'CVE' | 'ASSET' | 'INCIDENT' | 'HASH' | 'EVIDENCE' | 'THREAT';
  title: string;
  subtitle: string;
  severity?: Severity;
  confidence?: number;
  linkUrl: string;
  matchField: string;
  rawEvent?: SecurityEvent;
}

export interface AISearchInterpretation {
  query: string;
  interpretedIntent: string;
  extractedEntities: Array<{
    type: string;
    value: string;
  }>;
  confidence: number;
  evidenceGroundingIds: string[];
  results: SearchResultItem[];
  astQueryPlan?: {
    filters: Record<string, any>;
    bounds: { startEpoch?: number; endEpoch?: number; limit: number };
  };
  groundedSummary?: string;
  totalCount?: number;
}
