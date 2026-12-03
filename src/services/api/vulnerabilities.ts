import { apiClient, USE_MOCK_API } from './client';
import { Vulnerability } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface LiveVulnerability {
  id: string;
  cveId: string;
  title: string;
  description: string;
  severity: string;
  cvssScore: number;
  packageName?: string | null;
  packageVersion?: string | null;
  fixVersion?: string | null;
  affectedAgentId?: string | null;
  affectedAssetName?: string | null;
  detectedAt?: string | null;
  referenceUrl?: string | null;
  status: string;
  orgId?: string | null;
}

export interface LiveVulnerabilitiesResponse {
  indexer_connected: boolean;
  indexer_error?: string | null;
  total: number;
  vulnerabilities: LiveVulnerability[];
}

export const vulnerabilitiesApi = {
  async getVulnerabilities(): Promise<Vulnerability[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.vulnerabilities];
    }
    const response = await apiClient.get<Vulnerability[]>('/vulnerabilities');
    return response.data;
  },

  async getLiveVulnerabilities(params?: {
    agentId?: string;
    severity?: string;
    cveId?: string;
    page?: number;
    size?: number;
  }): Promise<LiveVulnerabilitiesResponse> {
    if (USE_MOCK_API) {
      return {
        indexer_connected: false,
        indexer_error: 'Demo mode active — live vulnerability index disabled',
        total: 0,
        vulnerabilities: [],
      };
    }
    const response = await apiClient.get<LiveVulnerabilitiesResponse>('/vulnerabilities/live', {
      params,
    });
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
