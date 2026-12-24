import { apiClient, USE_MOCK_API } from './client';

export interface AttackGraphNode {
  id: string;
  label: string;
  subLabel?: string;
  type:
    | 'host'
    | 'user'
    | 'src_ip'
    | 'dst_ip'
    | 'process'
    | 'file'
    | 'cve'
    | 'mitre'
    | 'incident'
    | 'evidence'
    | string;
  entityType?: string;
  entityKey?: string;
  riskScore?: number;
  trustScore?: number;
  severity?: string;
  epistemicType?: 'CONFIRMED_OBSERVATION' | 'ANALYST_HYPOTHESIS' | 'AI_INFERENCE' | 'MISSING_INFORMATION' | string;
  csql_pivot_query?: string;
  metadata?: Record<string, unknown>;
}

export interface AttackGraphEdge {
  source: string;
  target: string;
  relationship: string;
  description?: string;
  evidenceId?: string;
  csql_pivot_query?: string;
  supportingEvidenceIds?: string[];
  confidence: number;
}

export interface AttackGraphTimelineEvent {
  timestamp: string;
  source: string;
  target: string;
  sourceLabel?: string;
  targetLabel?: string;
  relationship: string;
  description?: string;
  severity?: string;
  evidenceId?: string;
  csql_pivot_query?: string;
}

export interface AttackGraphResponse {
  caseId?: string;
  incidentId?: string;
  nodeCount: number;
  edgeCount: number;
  totalNodes?: number;
  totalLinks?: number;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  links: AttackGraphEdge[];
  timeline: AttackGraphTimelineEvent[];
  entityTypesRepresented: string[];
  traversalMetrics?: {
    totalCandidateNodes: number;
    renderedNodes: number;
    renderedEdges: number;
    maxNodesLimit: number;
    maxEdgesLimit: number;
    maxDepthLimit: number;
    boundedTruncated: boolean;
  };
  annotations?: Array<{ id: string; nodeId: string; epistemicType: string; content: string; author: string; createdAt: string }>;
  engine_connected: boolean;
  engine_error?: string | null;
  indexer_connected: boolean;
  indexer_error?: string | null;
}

export interface AttackGraphExpandResponse {
  rootNodeId: string;
  nodeCount: number;
  edgeCount: number;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  links: AttackGraphEdge[];
  timeline: AttackGraphTimelineEvent[];
  engine_connected: boolean;
  engine_error?: string | null;
  indexer_connected: boolean;
  indexer_error?: string | null;
}

export interface ForensicAdapterInfo {
  identifier: string;
  adapterId: string;
  name: string;
  version: string;
  licenseInfo: string;
  supportedOS: string[];
  supportedArtefacts: string[];
  requiredPermissions: string[];
  resourceRequirements: Record<string, unknown>;
  securityRestrictions: string[];
  testStatus: string;
  health: {
    status: string;
    version: string;
    checks: Record<string, boolean>;
    timestamp: string;
  };
}

export interface ForensicJobItem {
  id: string;
  orgId: string;
  caseId: string;
  evidenceId?: string;
  endpointId?: string;
  moduleType: string;
  toolAdapter: string;
  toolVersion: string;
  initiatingUser: string;
  approvalState: string;
  approvedBy?: string;
  status: 'AWAITING_APPROVAL' | 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
  progress: number;
  progressPercent: number;
  parameters: Record<string, unknown>;
  results: Record<string, unknown>;
  resultEvidenceIds: string[];
  extractedEvidenceIds: string[];
  errorDetails?: string;
  resourceUsage: Record<string, unknown>;
  startedAt?: string;
  completedAt?: string;
  createdAt: string;
}

export interface ForensicReportItem {
  id: string;
  orgId: string;
  caseId: string;
  jobId?: string;
  title: string;
  investigationObjective: string;
  leadAnalyst: string;
  targetSystems: string[];
  collectionScope: Record<string, unknown>;
  acquisitionMethodology: string;
  methodologyStandard: string;
  evidenceInventory: Array<Record<string, unknown>>;
  extractedArtefacts: Record<string, unknown>;
  analysisFindings: Array<Record<string, unknown>>;
  suspiciousObservations: Array<Record<string, unknown>>;
  timeline: Array<Record<string, unknown>>;
  mitreMapping: Array<Record<string, unknown>>;
  confidenceScore: number;
  limitations?: string;
  recommendedActions: string[];
  analystConclusion: string;
  chainOfCustodyHistory: Array<Record<string, unknown>>;
  classificationBanner: string;
  reportSections: Record<string, unknown>;
  status: string;
  createdAt: string;
}

export interface MitreCoverageData {
  totalCatalogTechniques: number;
  coveredTechniqueCount: number;
  coveragePercentage: number;
  mappedTechniques: string[];
  visibilityGaps: Array<{
    id: string;
    name: string;
    tactic: string;
    description: string;
  }>;
}

export const dfirApi = {
  async listAdapters(): Promise<ForensicAdapterInfo[]> {
    if (USE_MOCK_API) {
      return [
        {
          identifier: 'CYBERSHARK_ENDPOINT_COLLECTOR',
          adapterId: 'CYBERSHARK_ENDPOINT_COLLECTOR',
          name: 'CyberShark Endpoint Forensic Collector',
          version: '2.4.0',
          licenseInfo: 'Commercial',
          supportedOS: ['Windows', 'Linux', 'macOS'],
          supportedArtefacts: ['RUNNING_PROCESSES', 'NETWORK_CONNECTIONS', 'LOGGED_IN_USERS', 'SYSTEM_SERVICES'],
          requiredPermissions: ['L2_ANALYST'],
          resourceRequirements: { max_cpu_percent: 30 },
          securityRestrictions: ['Read-only volatile collection'],
          testStatus: 'VERIFIED',
          health: { status: 'HEALTHY', version: '2.4.0', checks: { initialized: true }, timestamp: new Date().toISOString() },
        },
      ];
    }
    const res = await apiClient.get<ForensicAdapterInfo[]>('/dfir/adapters');
    return res.data;
  },

  async submitJob(req: {
    moduleType: string;
    toolAdapter: string;
    caseId?: string;
    endpointId?: string;
    parameters?: Record<string, unknown>;
    requiresApproval?: boolean;
  }): Promise<ForensicJobItem> {
    const res = await apiClient.post<ForensicJobItem>('/dfir/jobs', req);
    return res.data;
  },

  async listJobs(caseId?: string): Promise<ForensicJobItem[]> {
    const url = caseId ? `/dfir/jobs?caseId=${encodeURIComponent(caseId)}` : '/dfir/jobs';
    const res = await apiClient.get<ForensicJobItem[]>(url);
    return res.data;
  },

  async getJob(jobId: string): Promise<ForensicJobItem> {
    const res = await apiClient.get<ForensicJobItem>(`/dfir/jobs/${jobId}`);
    return res.data;
  },

  async approveJob(jobId: string, approverName?: string): Promise<ForensicJobItem> {
    const res = await apiClient.post<ForensicJobItem>(`/dfir/jobs/${jobId}/approve`, { approverName });
    return res.data;
  },

  async cancelJob(jobId: string): Promise<{ jobId: string; status: string }> {
    const res = await apiClient.post<{ jobId: string; status: string }>(`/dfir/jobs/${jobId}/cancel`);
    return res.data;
  },

  async generateReport(req: {
    caseId: string;
    investigationObjective: string;
    jobId?: string;
    analystConclusion?: string;
    recommendedActions?: string[];
  }): Promise<ForensicReportItem> {
    const res = await apiClient.post<ForensicReportItem>('/dfir/reports', req);
    return res.data;
  },

  async listReports(caseId?: string): Promise<ForensicReportItem[]> {
    const url = caseId ? `/dfir/reports?caseId=${encodeURIComponent(caseId)}` : '/dfir/reports';
    const res = await apiClient.get<ForensicReportItem[]>(url);
    return res.data;
  },

  async getReport(reportId: string): Promise<ForensicReportItem> {
    const res = await apiClient.get<ForensicReportItem>(`/dfir/reports/${reportId}`);
    return res.data;
  },

  async exportReportMarkdown(reportId: string): Promise<{ reportId: string; markdown: string }> {
    const res = await apiClient.get<{ reportId: string; markdown: string }>(`/dfir/reports/${reportId}/export/markdown`);
    return res.data;
  },

  async getMitreCoverage(): Promise<MitreCoverageData> {
    const res = await apiClient.get<MitreCoverageData>('/mitre/coverage');
    return res.data;
  },

  async executeEvidenceBeforeAction(req: {
    incidentId: string;
    actionType: string;
    targetEntity: string;
    targetType?: string;
    emergencyOverride?: boolean;
  }): Promise<{
    success: boolean;
    awaitingApproval?: boolean;
    actionId?: string;
    evidenceId?: string;
    steps: Array<{ step: number; name: string; status?: string; [k: string]: unknown }>;
    message?: string;
  }> {
    const res = await apiClient.post('/soar/evidence-before-action', req);
    return res.data;
  },

  async rollbackAction(actionId: string, approverName: string): Promise<Record<string, unknown>> {
    const res = await apiClient.post(`/soar/actions/${actionId}/rollback`, { approverName });
    return res.data;
  },

  async createWorkingCopy(evidenceId: string, objective: string): Promise<Record<string, unknown>> {
    const res = await apiClient.post(`/evidence/${evidenceId}/working-copy`, { objective });
    return res.data;
  },

  async setLegalHold(evidenceId: string, enabled: boolean, reason: string): Promise<Record<string, unknown>> {
    const res = await apiClient.post(`/evidence/${evidenceId}/legal-hold`, { enabled, reason });
    return res.data;
  },

  async exportManifest(evidenceIds: string[]): Promise<Record<string, unknown>> {
    const res = await apiClient.post('/evidence/export-manifest', { evidenceIds });
    return res.data;
  },

  async getAttackGraph(params?: {
    caseId?: string;
    incidentId?: string;
    severity?: string;
    startTime?: string;
    endTime?: string;
    minConfidence?: number;
    includeLive?: boolean;
    maxNodes?: number;
    maxEdges?: number;
    maxDepth?: number;
  }): Promise<AttackGraphResponse> {
    const res = await apiClient.get<AttackGraphResponse>('/dfir/graph', { params });
    return res.data;
  },

  async expandAttackGraph(payload: {
    nodeId?: string;
    entityType?: string;
    entityValue?: string;
    severity?: string;
    startTime?: string;
    endTime?: string;
  }): Promise<AttackGraphExpandResponse> {
    const res = await apiClient.post<AttackGraphExpandResponse>('/dfir/graph/expand', payload);
    return res.data;
  },
};
