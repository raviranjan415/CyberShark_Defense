import { apiClient, USE_MOCK_API } from './client';
import { AuditEntry, ReportItem, ConnectorHealth, DashboardMetrics } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export const auditApi = {
  async getAuditLogs(): Promise<AuditEntry[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.auditLogs];
    }
    const response = await apiClient.get<AuditEntry[]>('/audit');
    return response.data;
  },
};

export const reportsApi = {
  async getReports(): Promise<ReportItem[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.reports];
    }
    const response = await apiClient.get<ReportItem[]>('/reports');
    return response.data;
  },

  async generateReport(type: ReportItem['type'], title: string): Promise<ReportItem> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 1200)); // simulate generation progress
      const newReport: ReportItem = {
        id: `RPT-${(mockStateStore.reports.length + 1).toString().padStart(3, '0')}`,
        title: title || `${type} Generated Report ${new Date().toLocaleDateString()}`,
        type,
        generatedAt: new Date().toISOString(),
        format: 'PDF',
        sizeBytes: Math.floor(1200000 + Math.random() * 2000000),
        generatedBy: 'Sarah Vance',
        status: 'READY',
        summary: `Automated ${type.toLowerCase()} report successfully rendered with cryptographic signature.`,
      };
      mockStateStore.reports.unshift(newReport);
      return newReport;
    }
    const response = await apiClient.post<ReportItem>('/reports/generate', { type, title });
    return response.data;
  },
};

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
};
