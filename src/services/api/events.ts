import { apiClient, USE_MOCK_API } from './client';
import { SecurityEvent } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface EventQueryParams {
  query?: string;
  severity?: string;
  source?: string;
  host?: string;
  user?: string;
  timeRange?: string;
  page?: number;
  limit?: number;
}

export const eventsApi = {
  async getEvents(params?: EventQueryParams): Promise<{ events: SecurityEvent[]; total: number }> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 250));
      let list = [...mockStateStore.events];

      if (params?.query) {
        const q = params.query.toLowerCase();
        list = list.filter(
          (e) =>
            e.eventType.toLowerCase().includes(q) ||
            e.host.toLowerCase().includes(q) ||
            e.user.toLowerCase().includes(q) ||
            e.sourceIp.includes(q) ||
            e.destinationIp.includes(q) ||
            (e.rawLog && e.rawLog.toLowerCase().includes(q))
        );
      }
      if (params?.severity && params.severity !== 'all') {
        list = list.filter((e) => e.severity === params.severity);
      }
      if (params?.source && params.source !== 'all') {
        list = list.filter((e) => e.source === params.source);
      }
      if (params?.host) {
        list = list.filter((e) => e.host.toLowerCase().includes(params.host!.toLowerCase()));
      }

      const total = list.length;
      const page = params?.page || 1;
      const limit = params?.limit || 50;
      const start = (page - 1) * limit;
      const paginated = list.slice(start, start + limit);

      return { events: paginated, total };
    }
    const response = await apiClient.get<{ events: SecurityEvent[]; total: number }>('/events', {
      params,
    });
    return response.data;
  },

  async getEventById(id: string): Promise<SecurityEvent | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 150));
      return mockStateStore.events.find((e) => e.id === id) || null;
    }
    const response = await apiClient.get<SecurityEvent>(`/events/${id}`);
    return response.data;
  },
};
