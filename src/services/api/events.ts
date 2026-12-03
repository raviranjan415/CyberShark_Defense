import { apiClient, USE_MOCK_API } from './client';
import { SecurityEvent } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface NormalizedLogEvent extends SecurityEvent {
  host_ip?: string;
  rule_id?: string;
  rule?: string;
  mitre?: string | string[];
  src_ip?: string;
  dst_ip?: string;
  process?: string;
  file?: string;
  filePath?: string;
  message?: string;
  raw_event?: Record<string, any> | string;
  agent_id?: string;
  agent_name?: string;
  batch_id?: string;
  event_type?: string;
  _id?: string;
  _index?: string;
}

export interface EventQueryParams {
  query?: string;
  batchId?: string;
  severity?: string;
  source?: string;
  host?: string;
  agentId?: string;
  user?: string;
  sourceIp?: string;
  destinationIp?: string;
  timeRange?: string;
  startTime?: string;
  endTime?: string;
  sortOrder?: 'asc' | 'desc';
  excludeFilters?: Array<{ field: string; value: string }>;
  page?: number;
  limit?: number;
}

export interface LogSearchResponse {
  events: NormalizedLogEvent[];
  total: number;
  histogram?: Array<{ start?: string; timestamp?: string; count: number; critical?: number; high?: number }>;
  facets?: Record<string, Array<{ value?: string; key?: string; count: number }>>;
  took_ms?: number;
  backend?: string;
  indexer_connected?: boolean;
  indexer_error?: string | null;
  indexPattern?: string;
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

  async searchLogs(params?: EventQueryParams): Promise<LogSearchResponse> {
    const response = await apiClient.post<LogSearchResponse>('/logs/search', {
      query: params?.query || undefined,
      batchId: params?.batchId || undefined,
      severity: params?.severity && params.severity !== 'all' ? params.severity : undefined,
      agentId: params?.agentId || undefined,
      hostname: params?.host || undefined,
      user: params?.user || undefined,
      sourceIp: params?.sourceIp || undefined,
      destinationIp: params?.destinationIp || undefined,
      startTime: params?.startTime || undefined,
      endTime: params?.endTime || undefined,
      excludeFilters: params?.excludeFilters?.length ? params.excludeFilters : undefined,
      page: params?.page || 1,
      size: params?.limit || 50,
      sortOrder: params?.sortOrder || 'desc',
    });
    return response.data;
  },

  async getLogsGet(params?: EventQueryParams): Promise<LogSearchResponse> {
    const response = await apiClient.get<LogSearchResponse>('/logs', {
      params: {
        q: params?.query || undefined,
        batch_id: params?.batchId || undefined,
        severity: params?.severity && params.severity !== 'all' ? params.severity : undefined,
        host: params?.host || undefined,
        agentId: params?.agentId || undefined,
        user: params?.user || undefined,
        sourceIp: params?.sourceIp || undefined,
        destinationIp: params?.destinationIp || undefined,
        startTime: params?.startTime || undefined,
        endTime: params?.endTime || undefined,
        timeRange: params?.timeRange || undefined,
        page: params?.page || 1,
        size: params?.limit || 50,
        sortOrder: params?.sortOrder || 'desc',
      },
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

  async getEventStats(timeWindowHours: number = 24): Promise<any> {
    if (USE_MOCK_API) {
      return {
        total_events: mockStateStore.events.length,
        eps: 12.4,
        timeline: Array.from({ length: 12 }, (_, i) => ({
          start: `${i * 2}:00`,
          count: 20 + (i * 7) % 30,
          critical: i % 4 === 0 ? 2 : 0,
          high: i % 3 === 0 ? 3 : 0,
        })),
      };
    }
    const response = await apiClient.get('/events/stats', {
      params: { timeWindowHours },
    });
    return response.data;
  },
};
