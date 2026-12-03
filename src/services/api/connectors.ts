import { apiClient, USE_MOCK_API } from './client';
import { ConnectorHealth, DashboardMetrics } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface UploadPreviewResponse {
  filename: string;
  detectedFormat: string;
  detectedTimestampField: string;
  sourcetype: string;
  sourceName: string;
  targetIndex: string;
  totalRowsDetected: number;
  parseErrorsCount: number;
  extractedFields: string[];
  previewRows: Array<Record<string, any>>;
}

export interface UploadCommitResponse {
  success: boolean;
  upload_batch_id: string;
  ingested_count: number;
  dlq_count: number;
  failed_count: number;
  duplicate_count: number;
  acceptedIds: string[];
  errors: string[];
  searchQuery?: string;
}

export const connectorsApi = {
  async getConnectors(): Promise<ConnectorHealth[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.connectors];
    }
    const response = await apiClient.get<ConnectorHealth[]>('/connectors');
    return response.data;
  },

  async getDashboardMetrics(): Promise<DashboardMetrics> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 150));
      return { ...mockStateStore.metrics };
    }
    const response = await apiClient.get<DashboardMetrics>('/dashboard/metrics');
    return response.data;
  },

  async previewUpload(formData: FormData): Promise<UploadPreviewResponse> {
    const response = await apiClient.post<UploadPreviewResponse>('/ingest/upload/preview', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  },

  async commitUpload(formData: FormData): Promise<UploadCommitResponse> {
    const response = await apiClient.post<UploadCommitResponse>('/ingest/upload/commit', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  },
};
