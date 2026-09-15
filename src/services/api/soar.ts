import { apiClient, USE_MOCK_API } from './client';
import { SOARActionRequest, Playbook, PolicyRule, PolicySimulationScenario } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export const soarApi = {
  async getActionRequests(): Promise<SOARActionRequest[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.soarActions];
    }
    const response = await apiClient.get<SOARActionRequest[]>('/soar/actions');
    return response.data;
  },

  async approveAction(actionId: string, approverName: string): Promise<SOARActionRequest | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 450));
      return mockStateStore.approveSoarAction(actionId, approverName);
    }
    const response = await apiClient.post<SOARActionRequest>(`/soar/actions/${actionId}/approve`, {
      approverName,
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
