import { apiClient, USE_MOCK_API } from './client';

export interface EngineAgentSummary {
  active: number;
  disconnected: number;
  pending: number;
  never_connected: number;
  total: number;
}

export interface EngineAgent {
  id: string;
  forwarderId?: string;
  hostname: string;
  ipAddress?: string;
  osType?: string;
  version?: string;
  status: string;
  engineStatus?: string;
  groups: string[];
  lastHeartbeat?: string | null;
  enrolledAt?: string | null;
  engineConnected?: boolean;
  source?: string;
}

export interface EngineGroup {
  name: string;
  count?: number;
  mergedSum?: string;
}

export interface EngineOverviewResponse {
  orgId: string;
  engine_connected: boolean;
  engine_error?: string | null;
  summary: EngineAgentSummary;
  agents: EngineAgent[];
  groups: EngineGroup[];
}

export interface OnboardingCommandsResponse {
  orgId: string;
  brand: string;
  managerHost: string;
  group: string;
  windowsPowershell: string;
  linuxBash: string;
}

export interface ScaPolicy {
  policyId: string;
  name: string;
  description?: string;
  score: number;
  pass: number;
  fail: number;
  invalid: number;
  totalChecks: number;
  endScan?: string | null;
  hashFile?: string | null;
}

export interface ScaCheck {
  id: string | number;
  policyId?: string;
  title: string;
  description?: string;
  rationale?: string;
  remediation?: string;
  command?: string;
  result: string;
  compliance?: Array<Record<string, any>>;
}

export interface EngineRule {
  id: string | number;
  description: string;
  level: number;
  groups: string[];
  mitre: Record<string, any>;
  filename: string;
  status: string;
  compliance: Record<string, any>;
}

export interface EngineDecoder {
  name: string;
  filename: string;
  position?: number;
  status: string;
  details: Record<string, any>;
}

export interface EngineCdbList {
  filename: string;
  relative_dirname?: string;
  entries?: Record<string, string>;
}

export interface LogtestResponse {
  engine_connected: boolean;
  engine_error?: string | null;
  token?: string | null;
  alert: boolean;
  decoder: Record<string, any>;
  rule: Record<string, any>;
  decodedFields: Record<string, any>;
  messages: string[];
}

export interface MitreLiveMatrixResponse {
  orgId: string;
  engine_connected: boolean;
  engine_error?: string | null;
  indexer_connected: boolean;
  indexer_error?: string | null;
  provenance?: {
    framework: string;
    releaseVersion: string;
    sourceUrl: string;
    retrievedAt: string;
    historicalVersions?: Array<{ version: string; released: string; notes: string }>;
  };
  coverage?: {
    totalCatalogTechniques: number;
    activelyMappedTechniques: number;
    testedTechniques: number;
    availableTelemetryTechniques: number;
    observedDetectionsCount: number;
    unclassifiedFindings: number;
    coveragePercentage: number;
  };
  tactics: Array<Record<string, any>>;
  techniques: Array<{
    id: string;
    name: string;
    tactics: string[];
    hitCount: number;
    url?: string | null;
  }>;
  hitCounts: Record<string, number>;
}

export const engineApi = {
  async getOverview(params?: {
    status_filter?: string;
    group?: string;
    search?: string;
  }): Promise<EngineOverviewResponse> {
    if (USE_MOCK_API) {
      return {
        orgId: 'default-org',
        engine_connected: false,
        engine_error: 'Demo mode active',
        summary: { active: 0, disconnected: 0, pending: 0, never_connected: 0, total: 0 },
        agents: [],
        groups: [],
      };
    }
    const response = await apiClient.get<EngineOverviewResponse>('/forwarders/engine/overview', {
      params,
    });
    return response.data;
  },

  async getGroups(): Promise<{ engine_connected: boolean; engine_error?: string | null; groups: EngineGroup[] }> {
    if (USE_MOCK_API) {
      return { engine_connected: false, engine_error: 'Demo mode active', groups: [] };
    }
    const response = await apiClient.get('/forwarders/groups');
    return response.data;
  },

  async getOnboardingCommands(params?: {
    group?: string;
    agentName?: string;
    serverHost?: string;
  }): Promise<OnboardingCommandsResponse> {
    const response = await apiClient.get<OnboardingCommandsResponse>('/forwarders/onboarding/commands', {
      params,
    });
    return response.data;
  },

  async restartAgent(agentId: string): Promise<{
    restarted: boolean;
    forwarderId: string;
    engine_connected: boolean;
    engine_error?: string | null;
  }> {
    const response = await apiClient.post(`/agents/${encodeURIComponent(agentId)}/restart`);
    return response.data;
  },

  async deleteAgent(agentId: string): Promise<{
    deleted: boolean;
    forwarderId: string;
    engine_connected?: boolean;
    engine_error?: string | null;
    source?: string;
  }> {
    const response = await apiClient.delete(`/agents/${encodeURIComponent(agentId)}`);
    return response.data;
  },

  async assignGroup(
    agentId: string,
    groupId: string
  ): Promise<{ assigned: boolean; forwarderId: string; group: string; engine_connected: boolean; engine_error?: string | null }> {
    const response = await apiClient.put(
      `/agents/${encodeURIComponent(agentId)}/group/${encodeURIComponent(groupId)}`
    );
    return response.data;
  },

  async removeGroup(
    agentId: string,
    groupId: string
  ): Promise<{ removed: boolean; forwarderId: string; group: string; engine_connected: boolean; engine_error?: string | null }> {
    const response = await apiClient.delete(
      `/agents/${encodeURIComponent(agentId)}/group/${encodeURIComponent(groupId)}`
    );
    return response.data;
  },

  async reconcileForwarder(forwarderId: string): Promise<any> {
    const response = await apiClient.get(`/forwarders/${encodeURIComponent(forwarderId)}/reconcile`);
    return response.data;
  },
};

export const postureApi = {
  async getScaPolicies(agentId: string): Promise<{
    orgId: string;
    agentId: string;
    engine_connected: boolean;
    engine_error?: string | null;
    policies: ScaPolicy[];
  }> {
    if (USE_MOCK_API) {
      return { orgId: 'default-org', agentId, engine_connected: false, engine_error: 'Demo mode active', policies: [] };
    }
    const response = await apiClient.get(`/posture/sca/${encodeURIComponent(agentId)}`);
    return response.data;
  },

  async getScaChecks(
    agentId: string,
    policyId: string,
    params?: { result?: string; limit?: number; offset?: number }
  ): Promise<{
    orgId: string;
    agentId: string;
    policyId: string;
    engine_connected: boolean;
    engine_error?: string | null;
    total: number;
    checks: ScaCheck[];
  }> {
    if (USE_MOCK_API) {
      return {
        orgId: 'default-org',
        agentId,
        policyId,
        engine_connected: false,
        engine_error: 'Demo mode active',
        total: 0,
        checks: [],
      };
    }
    const response = await apiClient.get(
      `/posture/sca/${encodeURIComponent(agentId)}/checks/${encodeURIComponent(policyId)}`,
      { params }
    );
    return response.data;
  },
};

export const detectionEngineApi = {
  async getEngineRules(params?: {
    limit?: number;
    offset?: number;
    search?: string;
    group?: string;
    level?: number;
    status_filter?: string;
  }): Promise<{
    engine_connected: boolean;
    engine_error?: string | null;
    total: number;
    rules: EngineRule[];
  }> {
    if (USE_MOCK_API) {
      return { engine_connected: false, engine_error: 'Demo mode active', total: 0, rules: [] };
    }
    const response = await apiClient.get('/detection-engine/engine/rules', { params });
    return response.data;
  },

  async getEngineDecoders(params?: {
    limit?: number;
    offset?: number;
    search?: string;
  }): Promise<{
    engine_connected: boolean;
    engine_error?: string | null;
    total: number;
    decoders: EngineDecoder[];
  }> {
    if (USE_MOCK_API) {
      return { engine_connected: false, engine_error: 'Demo mode active', total: 0, decoders: [] };
    }
    const response = await apiClient.get('/detection-engine/engine/decoders', { params });
    return response.data;
  },

  async getEngineLists(params?: {
    filename?: string;
    limit?: number;
    offset?: number;
  }): Promise<{
    engine_connected: boolean;
    engine_error?: string | null;
    total?: number;
    lists?: EngineCdbList[];
    filename?: string;
    content?: any;
  }> {
    if (USE_MOCK_API) {
      return { engine_connected: false, engine_error: 'Demo mode active', total: 0, lists: [] };
    }
    const response = await apiClient.get('/detection-engine/engine/lists', { params });
    return response.data;
  },

  async runLogtest(payload: {
    event: string;
    logFormat?: string;
    location?: string;
    token?: string;
  }): Promise<LogtestResponse> {
    const response = await apiClient.post<LogtestResponse>('/detection-engine/logtest', payload);
    return response.data;
  },

  async getMitreLiveMatrix(): Promise<MitreLiveMatrixResponse> {
    if (USE_MOCK_API) {
      return {
        orgId: 'default-org',
        engine_connected: false,
        engine_error: 'Demo mode active',
        indexer_connected: false,
        indexer_error: 'Demo mode active',
        tactics: [],
        techniques: [],
        hitCounts: {},
      };
    }
    const response = await apiClient.get<MitreLiveMatrixResponse>('/mitre/live-matrix');
    return response.data;
  },

  async getOwaspCatalogs(): Promise<any> {
    const response = await apiClient.get('/mitre/owasp');
    return response.data;
  },

  async exportFrameworks(format: 'csv' | 'pdf'): Promise<Blob> {
    const response = await apiClient.get('/mitre/frameworks/export', {
      params: { format },
      responseType: 'blob',
    });
    return response.data;
  },
};

export const systemHealthApi = {
  async getSystemHealth(): Promise<any> {
    const response = await apiClient.get('/system-health');
    return response.data;
  },

  async getPipeline(): Promise<any> {
    const response = await apiClient.get('/system-health/pipeline');
    return response.data;
  },

  async listBackups(): Promise<{ backups: any[]; total: number }> {
    const response = await apiClient.get('/system-health/backups');
    return response.data;
  },

  async createBackup(): Promise<any> {
    const response = await apiClient.post('/system-health/backup');
    return response.data;
  },

  async verifyRestoreStaging(backupId: string): Promise<any> {
    const response = await apiClient.post('/system-health/restore/verify', { backupId });
    return response.data;
  },

  async getDiagnosticBundle(): Promise<any> {
    const response = await apiClient.get('/system-health/diagnostic-bundle');
    return response.data;
  },
};
