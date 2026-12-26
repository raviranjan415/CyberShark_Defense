import { apiClient, USE_MOCK_API } from './client';
import { SOARActionRequest, Playbook, PolicyRule, PolicySimulationScenario } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface SoarDryRunPreview {
  dryRun: true;
  executed: false;
  actionId?: string;
  approvalStatus?: string;
  requiresApproval?: boolean;
  actionType: string;
  targetEntity: string;
  targetType?: string;
  incidentId?: string;
  targetAgentIds: string[];
  command: string;
  arguments: string[];
  dispatchMode: string;
  expectedRollback: string;
  policyRule?: string;
}

export const soarApi = {
  async getActionRequests(): Promise<SOARActionRequest[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.soarActions];
    }
    const response = await apiClient.get<SOARActionRequest[]>('/soar/actions');
    return response.data;
  },

  async createAction(payload: {
    incidentId: string;
    actionType: string;
    targetEntity: string;
    targetType?: string;
    agentId?: string;
    ttlSeconds?: number;
    dryRun?: boolean;
    idempotencyKey?: string;
    requireSupervisorApproval?: boolean;
    title?: string;
  }): Promise<SOARActionRequest | SoarDryRunPreview> {
    const response = await apiClient.post<SOARActionRequest | SoarDryRunPreview>('/soar/actions', payload);
    return response.data;
  },

  async verifyOutcome(actionId: string): Promise<any> {
    const response = await apiClient.post(`/soar/actions/${encodeURIComponent(actionId)}/verify-outcome`, {});
    return response.data;
  },

  async getEmergencyStop(): Promise<{ orgId: string; active: boolean; reason?: string | null; toggledBy?: string | null; toggledAt?: string | null }> {
    const response = await apiClient.get('/soar/emergency-stop');
    return response.data;
  },

  async setEmergencyStop(active: boolean, reason: string): Promise<{ orgId: string; active: boolean; reason?: string | null; toggledBy?: string | null; toggledAt?: string | null }> {
    const response = await apiClient.post('/soar/emergency-stop', { active, reason });
    return response.data;
  },

  async getPlaybookDefinitions(): Promise<any[]> {
    const response = await apiClient.get<any[]>('/soar/playbook-definitions');
    return response.data;
  },

  async createPlaybookDefinition(payload: {
    name: string;
    category?: string;
    description?: string;
    triggerType?: string;
    nodes: Array<Record<string, any>>;
    edges: Array<Record<string, any>>;
    requiresApproval?: boolean;
    approvalRoleRequired?: string;
    requireSupervisorApproval?: boolean;
  }): Promise<any> {
    const response = await apiClient.post('/soar/playbook-definitions', payload);
    return response.data;
  },

  async executePlaybookDefinition(playbookId: string, payload: { incidentId: string; targetEntity: string }): Promise<any> {
    const response = await apiClient.post(`/soar/playbook-definitions/${encodeURIComponent(playbookId)}/execute`, payload);
    return response.data;
  },

  async dryRunAction(actionId: string): Promise<SoarDryRunPreview> {
    const response = await apiClient.post<SoarDryRunPreview>(`/soar/actions/${actionId}/dry-run`);
    return response.data;
  },

  async approveAction(
    actionId: string,
    approverName: string,
    dryRun = false
  ): Promise<SOARActionRequest | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 450));
      return mockStateStore.approveSoarAction(actionId, approverName);
    }
    const response = await apiClient.post<SOARActionRequest>(`/soar/actions/${actionId}/approve`, {
      approverName,
      dryRun,
    });
    return response.data;
  },

  async rejectAction(actionId: string, rejectorName: string): Promise<SOARActionRequest | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 300));
      return mockStateStore.rejectSoarAction(actionId, rejectorName);
    }
    const response = await apiClient.post<SOARActionRequest>(`/soar/actions/${actionId}/reject`, {
      rejectorName,
    });
    return response.data;
  },

  async retryAction(actionId: string): Promise<SOARActionRequest> {
    const response = await apiClient.post<SOARActionRequest>(`/soar/actions/${encodeURIComponent(actionId)}/retry`, {});
    return response.data;
  },

  async listRuns(): Promise<any[]> {
    const response = await apiClient.get<any[]>('/soar/runs');
    return response.data;
  },

  async startRun(payload: {
    playbookId?: string;
    incidentId: string;
    targetEntity: string;
    mode: 'MANUAL' | 'AI_ASSISTED' | 'AUTO_EXECUTE';
    pauseAfterStep?: number;
  }): Promise<any> {
    const response = await apiClient.post('/soar/runs', payload);
    return response.data;
  },

  async askAiOnRun(runId: string, stepIndex?: number): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/ask-ai`, null, {
      params: stepIndex !== undefined ? { stepIndex } : undefined,
    });
    return response.data;
  },

  async runStep(runId: string, stepIndex: number, manualNote?: string): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/steps/${stepIndex}/run`, {
      manualNote,
    });
    return response.data;
  },

  async aiDecisionOnStep(
    runId: string,
    stepIndex: number,
    decision: 'accept' | 'reject' | 'edit' | 'skip',
    reason = '',
    editedNote = ''
  ): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/steps/${stepIndex}/ai-decision`, {
      decision,
      reason,
      editedNote,
    });
    return response.data;
  },

  async skipStep(runId: string, stepIndex: number, reason: string): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/steps/${stepIndex}/skip`, {
      reason,
    });
    return response.data;
  },

  async retryStep(runId: string, stepIndex: number): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/steps/${stepIndex}/retry`, {});
    return response.data;
  },

  async pauseRun(runId: string, reason = 'Operator paused automation'): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/pause`, { reason });
    return response.data;
  },

  async resumeRun(runId: string, reason = 'Resumed remaining automation steps'): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/resume`, { reason });
    return response.data;
  },

  async takeManualControl(runId: string, reason = 'Operator took manual control'): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/takeover`, { reason });
    return response.data;
  },

  async investigateManually(runId: string, reason = 'Analyst manual investigation started'): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/investigate-manually`, { reason });
    return response.data;
  },

  async rollbackRun(runId: string): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/rollback`, {});
    return response.data;
  },

  async stopRun(runId: string, reason = 'Operator halted execution'): Promise<any> {
    const response = await apiClient.post(`/soar/runs/${encodeURIComponent(runId)}/stop`, { reason });
    return response.data;
  },

  async getPlaybooks(): Promise<Playbook[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.playbooks];
    }
    const response = await apiClient.get<Playbook[]>('/soar/playbooks');
    return response.data;
  },

  async getPolicies(): Promise<PolicyRule[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.policies];
    }
    const response = await apiClient.get<PolicyRule[]>('/policies');
    return response.data;
  },

  async runPolicySimulation(scenarioId: string): Promise<PolicySimulationScenario | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 600));
      return mockStateStore.simulationScenarios.find((s) => s.id === scenarioId) || null;
    }
    const response = await apiClient.post<PolicySimulationScenario>(`/policies/simulate/${scenarioId}`);
    return response.data;
  },
};
