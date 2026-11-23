import { apiClient, USE_MOCK_API } from './client';
import { ConnectorHealth, DashboardMetrics } from '../../types';
import { mockStateStore } from '../mock/mockStore';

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
