import { apiClient, USE_MOCK_API } from './client';
import { ThreatIndicator } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export const threatsApi = {
  async getThreats(): Promise<ThreatIndicator[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.threats];
    }
    const response = await apiClient.get<ThreatIndicator[]>('/threat-intelligence');
    return response.data;
  },

  async getThreatById(id: string): Promise<ThreatIndicator | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return (
        mockStateStore.threats.find(
          (t) => t.id === id || t.value.toLowerCase() === id.toLowerCase()
        ) || null
      );
    }
    const response = await apiClient.get<ThreatIndicator>(`/threat-intelligence/${id}`);
    return response.data;
  },
};
