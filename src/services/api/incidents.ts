import { apiClient, USE_MOCK_API } from './client';
import { Incident } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export const incidentsApi = {
  async getIncidents(): Promise<Incident[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.incidents];
    }
    const response = await apiClient.get<Incident[]>('/incidents');
    return response.data;
  },

  async getIncidentById(id: string): Promise<Incident | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return mockStateStore.incidents.find((i) => i.id === id) || null;
    }
    const response = await apiClient.get<Incident>(`/incidents/${id}`);
    return response.data;
  },

  async updateIncidentStatus(id: string, status: Incident['status']): Promise<Incident | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 300));
      const inc = mockStateStore.incidents.find((i) => i.id === id);
      if (inc) {
        inc.status = status;
        inc.updatedAt = new Date().toISOString();
      }
      return inc || null;
    }
    const response = await apiClient.patch<Incident>(`/incidents/${id}/status`, { status });
    return response.data;
  },
};
