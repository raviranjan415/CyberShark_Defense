import { apiClient, USE_MOCK_API } from './client';
import { Vulnerability } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export const vulnerabilitiesApi = {
  async getVulnerabilities(): Promise<Vulnerability[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.vulnerabilities];
    }
    const response = await apiClient.get<Vulnerability[]>('/vulnerabilities');
    return response.data;
  },

  async getVulnerabilityById(id: string): Promise<Vulnerability | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return (
        mockStateStore.vulnerabilities.find(
          (v) => v.id === id || v.cveId.toLowerCase() === id.toLowerCase()
        ) || null
      );
    }
    const response = await apiClient.get<Vulnerability>(`/vulnerabilities/${id}`);
    return response.data;
  },
};
