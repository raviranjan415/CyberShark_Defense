import { apiClient, USE_MOCK_API } from './client';
import { EvidenceItem, EvidenceGraphData } from '../../types';
import { mockStateStore } from '../mock/mockStore';
import { MOCK_EVIDENCE_GRAPH } from '../../mocks/mockData';

export interface CustodyChainEntry {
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
}

export interface EvidenceCaptureResponse {
  captured: boolean;
  engine_connected: boolean;
  engine_error?: string | null;
  assetId: string;
  agentId?: string;
  fileCount?: number;
  evidence?: EvidenceItem;
  chainOfCustody?: CustodyChainEntry[];
}

export interface EvidenceIntegrityVerificationResult {
  evidenceId?: string;
  verificationStatus?: string;
  verified: boolean;
  integrity_valid?: boolean;
  isIntegrityIntact?: boolean;
  expectedSha256?: string;
  computedSha256?: string;
  hash: string;
  trustScore: number;
  status?: string;
  chainOfCustody?: CustodyChainEntry[];
  provenanceChain?: Array<{
    step: string;
    actor: string;
    timestamp: string;
    signature: string;
  }>;
  timestamp: string;
}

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

  async verifyEvidenceIntegrity(
    evidenceId: string,
    currentPayload?: string
  ): Promise<EvidenceIntegrityVerificationResult> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 400));
      const ev = mockStateStore.evidence.find((e) => e.id === evidenceId);
      return {
        verified: true,
        integrity_valid: true,
        hash: ev?.contentHashSha256 || 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        trustScore: ev?.trustScore || 93,
        timestamp: new Date().toISOString(),
      };
    }
    const response = await apiClient.post<EvidenceIntegrityVerificationResult>(
      `/evidence/${evidenceId}/verify`,
      currentPayload !== undefined ? { currentPayload } : {}
    );
    return response.data;
  },

  async getCustodyChain(evidenceId: string): Promise<{
    evidenceId: string;
    contentHashSha256: string;
    integrity_valid: boolean;
    integrityStatus: string;
    chainOfCustody: CustodyChainEntry[];
  }> {
    const response = await apiClient.get(`/evidence/${evidenceId}/custody`);
    return response.data;
  },

  async transferCustody(
    evidenceId: string,
    payload: { previousCustodian: string; newCustodian: string; notes: string }
  ): Promise<Record<string, unknown>> {
    const response = await apiClient.post(`/evidence/${evidenceId}/transfer`, payload);
    return response.data;
  },

  async captureFimSnapshot(payload: {
    assetId: string;
    caseId?: string;
    incidentId?: string;
    limit?: number;
    search?: string;
  }): Promise<EvidenceCaptureResponse> {
    const response = await apiClient.post<EvidenceCaptureResponse>('/evidence/capture/fim', payload);
    return response.data;
  },

  async captureInventorySnapshot(payload: {
    assetId: string;
    caseId?: string;
    incidentId?: string;
  }): Promise<EvidenceCaptureResponse> {
    const response = await apiClient.post<EvidenceCaptureResponse>('/evidence/capture/inventory', payload);
    return response.data;
  },

  async uploadEvidenceFile(formData: FormData): Promise<EvidenceItem> {
    const response = await apiClient.post<EvidenceItem>('/evidence/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  },

  async createAccessLink(
    evidenceId: string,
    payload?: { expiresInMinutes?: number; maxDownloads?: number }
  ): Promise<{ evidenceId: string; token: string; expiresAt: string; maxDownloads: number; downloadPath: string }> {
    const response = await apiClient.post(`/evidence/${encodeURIComponent(evidenceId)}/access-link`, payload || {
      expiresInMinutes: 15,
      maxDownloads: 3,
    });
    return response.data;
  },

  async downloadEvidenceByToken(evidenceId: string, token: string): Promise<{ blob: Blob; sha256?: string }> {
    const response = await apiClient.get(`/evidence/download/${encodeURIComponent(evidenceId)}`, {
      params: { token },
      responseType: 'blob',
    });
    return {
      blob: response.data as Blob,
      sha256: (response.headers?.['x-evidence-sha256'] as string | undefined) || undefined,
    };
  },

  async getGraphAnnotations(caseId?: string): Promise<Array<{ id: string; nodeId: string; epistemicType: string; content: string; evidenceIds: string[]; author: string; createdAt: string }>> {
    const response = await apiClient.get('/evidence/graph/annotations', { params: caseId ? { caseId } : undefined });
    return response.data;
  },

  async addGraphAnnotation(payload: {
    nodeId: string;
    epistemicType: 'CONFIRMED_OBSERVATION' | 'ANALYST_HYPOTHESIS' | 'AI_INFERENCE' | 'MISSING_INFORMATION';
    content: string;
    caseId?: string;
    evidenceIds?: string[];
  }): Promise<any> {
    const response = await apiClient.post('/evidence/graph/annotations', payload);
    return response.data;
  },
};
