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

  async exportAuditLedger(format: 'json' | 'csv' = 'json', params?: { q?: string; action?: string; status?: string }): Promise<Blob> {
    const response = await apiClient.get('/audit/export', {
      params: { format, ...(params || {}) },
      responseType: 'blob',
    });
    return response.data;
  },

  async verifyAuditChain(): Promise<{
    valid: boolean;
    status: string;
    tamperCheckPassed?: boolean;
    orgId?: string;
    checked_count?: number;
    totalEntries: number;
    tampered_entry_ids?: string[];
    invalidEntries: string[];
    tamperedEntries?: Array<{ id: string; reason: string }>;
    headHash?: string;
    algorithm?: string;
  }> {
    const response = await apiClient.get('/audit/verify');
    return response.data;
  },
};

export interface ComplianceFrameworkSummary {
  framework: string;
  alertHits: number;
  topControls: Array<{ control: string; count: number }>;
}

export interface ComplianceReportResponse {
  orgId: string;
  brand: string;
  indexer_connected: boolean;
  indexer_error?: string | null;
  monitoredAssets: number;
  databaseAlerts: number;
  frameworks: Record<string, ComplianceFrameworkSummary>;
}

export const reportsApi = {
  async getReports(): Promise<ReportItem[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.reports];
    }
    const response = await apiClient.get<ReportItem[]>('/reports');
    return response.data;
  },

  async getComplianceReport(): Promise<ComplianceReportResponse> {
    if (USE_MOCK_API) {
      return {
        orgId: 'default-org',
        brand: 'CyberShark Defense',
        indexer_connected: false,
        indexer_error: 'Demo mode active — live compliance report disabled',
        monitoredAssets: 0,
        databaseAlerts: 0,
        frameworks: {},
      };
    }
    const response = await apiClient.get<ComplianceReportResponse>('/reports/compliance');
    return response.data;
  },

  async getComplianceCenter(jurisdiction?: string): Promise<any> {
    const response = await apiClient.get('/reports/compliance-center', {
      params: jurisdiction ? { jurisdiction } : undefined,
    });
    return response.data;
  },

  async updateOrgCompliancePolicy(payload: { jurisdiction?: string; retentionDays?: number }): Promise<any> {
    const response = await apiClient.patch('/organizations/current/policy', payload);
    return response.data;
  },

  async exportComplianceCenter(format: 'json' | 'csv' | 'pdf', jurisdiction?: string): Promise<Blob> {
    const response = await apiClient.get('/reports/compliance-center/export', {
      params: { format, ...(jurisdiction ? { jurisdiction } : {}) },
      responseType: 'blob',
    });
    return response.data;
  },

  async getCatalog(): Promise<Array<{ type: string; name: string; category: string; description: string }>> {
    const response = await apiClient.get('/reports/catalog');
    return response.data;
  },

  async getReportStatus(reportId: string): Promise<any> {
    const response = await apiClient.get(`/reports/${encodeURIComponent(reportId)}/status`);
    return response.data;
  },

  async reviewReport(reportId: string, reviewStatus: 'REVIEWED' | 'APPROVED', notes = ''): Promise<any> {
    const response = await apiClient.post(`/reports/${encodeURIComponent(reportId)}/review`, { reviewStatus, notes });
    return response.data;
  },

  async generateReport(
    type: string,
    title: string,
    fileFormat: 'PDF' | 'CSV' | 'JSON' | 'HTML' | 'DOCX' = 'PDF',
    parameters: Record<string, unknown> = {},
    asyncWorker = false
  ): Promise<ReportItem & Record<string, any>> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 400));
      const newReport: ReportItem = {
        id: `RPT-${(mockStateStore.reports.length + 1).toString().padStart(3, '0')}`,
        title: title || `${type} Report`,
        type: 'EXECUTIVE',
        generatedAt: new Date().toISOString(),
        format: fileFormat === 'JSON' ? 'JSON' : 'PDF',
        sizeBytes: 12000,
        generatedBy: 'Demo Mode',
        status: 'READY',
        summary: `Demo report`,
      };
      mockStateStore.reports.unshift(newReport);
      return newReport;
    }
    const response = await apiClient.post<ReportItem>('/reports/generate', {
      reportType: type,
      fileFormat,
      title,
      parameters,
      asyncWorker,
    });
    return response.data;
  },

  async downloadReportBlob(id: string, filename: string, format?: string): Promise<void> {
    const qs = format ? `?format=${encodeURIComponent(format)}` : '';
    const response = await apiClient.get(`/reports/${id}/download${qs}`, {
      responseType: 'blob',
    });
    const url = window.URL.createObjectURL(new Blob([response.data]));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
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
