import { apiClient, USE_MOCK_API } from './client';
import { EvidenceItem, EvidenceGraphData } from '../../types';
import { mockStateStore } from '../mock/mockStore';
import { MOCK_EVIDENCE_GRAPH } from '../../mocks/mockData';

export const evidenceApi = {
  async getEvidenceList(): Promise<EvidenceItem[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.evidence];
    }
    const response = await apiClient.get<EvidenceItem[]>('/evidence');
    return response.data;
  },

  async getEvidenceById(id: string): Promise<EvidenceItem | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return (
        mockStateStore.evidence.find(
          (e) => e.id.toLowerCase() === id.toLowerCase()
        ) || null
      );
    }
    const response = await apiClient.get<EvidenceItem>(`/evidence/${id}`);
    return response.data;
  },

  async getEvidenceGraph(): Promise<EvidenceGraphData> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 250));
      return { ...MOCK_EVIDENCE_GRAPH };
    }
    const response = await apiClient.get<EvidenceGraphData>('/evidence/graph');
    return response.data;
  },

  async verifyEvidenceIntegrity(evidenceId: string): Promise<{
    verified: boolean;
    hash: string;
    trustScore: number;
    timestamp: string;
  }> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 400));
      const ev = mockStateStore.evidence.find((e) => e.id === evidenceId);
      return {
        verified: true,
        hash: ev?.contentHashSha256 || 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        trustScore: ev?.trustScore || 93,
        timestamp: new Date().toISOString(),
      };
    }
    const response = await apiClient.post(`/evidence/${evidenceId}/verify-integrity`);
    return response.data;
  },
};
