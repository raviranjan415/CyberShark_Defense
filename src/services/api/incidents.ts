import { apiClient, USE_MOCK_API } from './client';
import { Incident, IncidentWorknote, SecurityEvent } from '../../types';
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

  async updateIncidentStatus(
    id: string,
    status: Incident['status'],
    closureClassification?: string,
    notes?: string
  ): Promise<Incident | null> {
    if (USE_MOCK_API) {
      const inc = mockStateStore.incidents.find((i) => i.id === id);
      if (inc) {
        inc.status = status;
        inc.updatedAt = new Date().toISOString();
      }
      return inc || null;
    }
    const response = await apiClient.patch<Incident>(`/incidents/${id}/status`, {
      status,
      closureClassification,
      notes,
    });
    return response.data;
  },

  async assignIncident(id: string, assignedAnalyst: string): Promise<Incident> {
    const response = await apiClient.patch<Incident>(`/incidents/${id}/assign`, { assignedAnalyst });
    return response.data;
  },

  async addWorknote(id: string, note: string): Promise<IncidentWorknote> {
    const response = await apiClient.post<IncidentWorknote>(`/incidents/${id}/notes`, { note });
    return response.data;
  },

  async getIncidentEvents(id: string): Promise<{ incidentId: string; eventIds: string[]; events: SecurityEvent[] }> {
    const response = await apiClient.get(`/incidents/${id}/events`);
    return response.data;
  },

  async correlateLiveAlerts(payload?: {
    windowMinutes?: number;
    minRuleLevel?: number;
  }): Promise<{
    synced: boolean;
    indexer_connected: boolean;
    indexer_error?: string | null;
    alertsScanned: number;
    qualifiedAlerts: number;
    correlatedClusters: number;
    createdIncidents: number;
    updatedIncidents: number;
    incidents: Incident[];
  }> {
    const response = await apiClient.post('/incidents/correlate-live', payload ?? {
      windowMinutes: 60,
      minRuleLevel: 7,
    });
    return response.data;
  },

  async updatePriority(id: string, priority: string, reason?: string): Promise<Incident> {
    const response = await apiClient.patch<Incident>(`/incidents/${encodeURIComponent(id)}/priority`, { priority, reason });
    return response.data;
  },

  async reopenIncident(id: string, reason: string): Promise<Incident> {
    const response = await apiClient.post<Incident>(`/incidents/${encodeURIComponent(id)}/reopen`, { reason });
    return response.data;
  },

  async mergeIncidents(targetId: string, sourceIncidentIds: string[], reason: string): Promise<Incident> {
    const response = await apiClient.post<Incident>(`/incidents/${encodeURIComponent(targetId)}/merge`, {
      sourceIncidentIds,
      reason,
    });
    return response.data;
  },

  async getComments(id: string): Promise<Array<{ id: string; author: string; authorRole?: string; body: string; createdAt: string }>> {
    const response = await apiClient.get(`/incidents/${encodeURIComponent(id)}/comments`);
    return response.data;
  },

  async addComment(id: string, note: string): Promise<{ id: string; author: string; authorRole?: string; body: string; createdAt: string }> {
    const response = await apiClient.post(`/incidents/${encodeURIComponent(id)}/comments`, { note });
    return response.data;
  },

  async getChecklist(id: string): Promise<{ incidentId: string; items: Array<{ id: string; title: string; completed: boolean; updatedBy?: string; updatedAt?: string }>; completedCount: number; totalCount: number }> {
    const response = await apiClient.get(`/incidents/${encodeURIComponent(id)}/checklist`);
    return response.data;
  },

  async updateChecklistItem(id: string, title: string, completed: boolean): Promise<{ incidentId: string; items: Array<{ id: string; title: string; completed: boolean; updatedBy?: string; updatedAt?: string }>; completedCount: number; totalCount: number }> {
    const response = await apiClient.post(`/incidents/${encodeURIComponent(id)}/checklist`, { title, completed });
    return response.data;
  },

  async attachEvidence(id: string, evidenceId: string, note?: string): Promise<Incident> {
    const response = await apiClient.post<Incident>(`/incidents/${encodeURIComponent(id)}/evidence`, { evidenceId, note });
    return response.data;
  },
};
