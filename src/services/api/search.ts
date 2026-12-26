import { apiClient } from './client';

export interface CsqlFieldSpec {
  name: string;
  type: string;
  values?: string[];
  description?: string;
}

export interface SearchFieldsResponse {
  fields: CsqlFieldSpec[];
  operators: string[];
  commands: string[];
  templates: string[];
}

export type SearchMode = 'CSQL' | 'NATURAL_LANGUAGE' | 'VISUAL';

export interface SearchQueryRequest {
  mode: SearchMode;
  query: string;
  timeRange?: string;
  startTime?: string;
  endTime?: string;
  filters?: Record<string, unknown>;
  groupBy?: string;
  aggFunction?: string;
  aggField?: string;
  sortBy?: string;
  limit?: number;
  cursor?: string | null;
  pageSize?: number;
  queryId?: string;
}

export interface TimelineBucket {
  start?: string;
  end?: string;
  timestamp?: string;
  count: number;
  critical?: number;
  high?: number;
}

export interface FacetBucket {
  value?: string;
  key?: string;
  count: number;
}

export interface SearchQueryResponse {
  success: boolean;
  grammarVersion?: string;
  mode?: string;
  query: string;
  queryId?: string;
  generatedCsql?: string;
  canonicalCsql?: string;
  csqlValid?: boolean;
  assumptions?: string[];
  explanation?: string;
  count: number;
  total: number;
  total_hits?: number;
  took_ms?: number;
  cursor?: string | null;
  nextCursor?: string | null;
  hasMore?: boolean;
  results: Array<Record<string, any>>;
  aggregatedResults?: Array<Record<string, any>>;
  histogram?: TimelineBucket[];
  timeline?: TimelineBucket[];
  facets?: Record<string, FacetBucket[]>;
  field_facets?: Record<string, FacetBucket[]>;
  compiled_dsl?: Record<string, any>;
  indexer_connected?: boolean;
  indexer_error?: string | null;
  explain?: Record<string, any>;
  ast?: Record<string, any>;
  evidence?: Array<Record<string, any>>;
  summary?: string;
}

export interface HuntRule {
  id: string;
  title: string;
  tactic: string;
  techniqueId: string;
  technique: string;
  description: string;
  csql: string;
}

export interface HuntsListResponse {
  hunts: HuntRule[];
  total: number;
}

export interface HuntRunResponse extends SearchQueryResponse {
  hunt: HuntRule;
}

export interface InvestigationBookmark {
  id: string;
  title: string;
  huntId?: string;
  query?: string;
  eventIds: string[];
  notes?: string;
  severity: string;
  createdBy?: string;
  createdAt?: string;
  promotedIncidentId?: string;
}

export interface PromoteBookmarkResponse {
  promoted: boolean;
  incident: {
    id: string;
    title?: string;
    severity?: string;
    status?: string;
  };
  bookmark: InvestigationBookmark;
}

export interface SavedQueryItem {
  id: string;
  title?: string;
  name?: string;
  query: string;
  mode?: string;
  timeRange?: string;
  createdAt?: string;
  createdBy?: string;
}

export interface QueryHistoryItem {
  id?: string;
  query: string;
  mode?: string;
  executedAt?: string;
  timestamp?: string;
  resultCount?: number;
  tookMs?: number;
}

export const searchApi = {
  async getFields(): Promise<SearchFieldsResponse> {
    const response = await apiClient.get<SearchFieldsResponse>('/search/fields');
    return response.data;
  },

  async getAutocomplete(prefix = ''): Promise<{ prefix: string; fields: string[]; operators: string[]; keywords: string[]; templates: string[]; suggestions: Array<{ label: string; kind: string }> }> {
    const response = await apiClient.get('/search/autocomplete', { params: { prefix } });
    return response.data;
  },

  async previewPlan(payload: SearchQueryRequest): Promise<{
    mode: string;
    grammarVersion: string;
    generatedCsql: string;
    canonicalCsql: string;
    valid: boolean;
    error?: string | null;
    assumptions: string[];
    explanation?: string;
    ast: Record<string, any>;
  }> {
    const response = await apiClient.post('/search/preview-plan', payload);
    return response.data;
  },

  async cancelQuery(queryId: string): Promise<{ cancelled: boolean; queryId: string }> {
    const response = await apiClient.post('/search/cancel', { queryId });
    return response.data;
  },

  async executeQuery(payload: SearchQueryRequest, signal?: AbortSignal): Promise<SearchQueryResponse> {
    const response = await apiClient.post<SearchQueryResponse>('/search/query', payload, { signal });
    return response.data;
  },

  async executeGet(params: {
    q?: string;
    query?: string;
    batch_id?: string;
    mode?: SearchMode;
    timeRange?: string;
    startTime?: string;
    endTime?: string;
  }, signal?: AbortSignal): Promise<SearchQueryResponse> {
    const response = await apiClient.get<SearchQueryResponse>('/search/query', { params, signal });
    return response.data;
  },

  async explainQuery(payload: SearchQueryRequest): Promise<Record<string, any>> {
    const response = await apiClient.post<Record<string, any>>('/search/explain', payload);
    return response.data;
  },

  async getSavedQueries(): Promise<SavedQueryItem[]> {
    const response = await apiClient.get<SavedQueryItem[] | { saved?: SavedQueryItem[]; queries?: SavedQueryItem[] }>('/search/saved');
    const data = response.data;
    if (Array.isArray(data)) return data;
    return data?.saved || data?.queries || [];
  },

  async saveQuery(payload: {
    title?: string;
    name?: string;
    query: string;
    mode?: string;
    timeRange?: string;
  }): Promise<SavedQueryItem> {
    const response = await apiClient.post<SavedQueryItem>('/search/saved', {
      ...payload,
      title: payload.title || payload.name || 'Saved Search',
    });
    return response.data;
  },

  async deleteSavedQuery(id: string): Promise<void> {
    await apiClient.delete(`/search/saved/${encodeURIComponent(id)}`);
  },

  async getHistory(limit = 15): Promise<QueryHistoryItem[]> {
    const response = await apiClient.get<QueryHistoryItem[] | { history?: QueryHistoryItem[] }>('/search/history', {
      params: { limit },
    });
    const data = response.data;
    if (Array.isArray(data)) return data;
    return data?.history || [];
  },

  async exportResults(params: {
    query: string;
    format: 'csv' | 'json';
    timeRange?: string;
  }): Promise<Blob> {
    const response = await apiClient.get<Blob>('/search/export', {
      params,
      responseType: 'blob',
    });
    return response.data;
  },

  async getHunts(): Promise<HuntsListResponse> {
    const response = await apiClient.get<HuntsListResponse>('/search/hunts');
    return response.data;
  },

  async runHunt(
    huntId: string,
    params?: { timeRange?: string; startTime?: string; endTime?: string },
  ): Promise<HuntRunResponse> {
    const response = await apiClient.post<HuntRunResponse>(
      `/search/hunts/${encodeURIComponent(huntId)}/run`,
      params || {},
    );
    return response.data;
  },

  async getBookmarks(): Promise<InvestigationBookmark[]> {
    const response = await apiClient.get<InvestigationBookmark[] | { bookmarks?: InvestigationBookmark[] }>(
      '/search/bookmarks',
    );
    const data = response.data;
    if (Array.isArray(data)) return data;
    return data?.bookmarks || [];
  },

  async createBookmark(payload: {
    title: string;
    huntId?: string;
    query?: string;
    eventIds: string[];
    notes?: string;
    severity: string;
  }): Promise<InvestigationBookmark> {
    const response = await apiClient.post<InvestigationBookmark | { bookmark: InvestigationBookmark }>(
      '/search/bookmarks',
      payload,
    );
    const data = response.data;
    return 'bookmark' in data ? data.bookmark : data;
  },

  async deleteBookmark(id: string): Promise<void> {
    await apiClient.delete(`/search/bookmarks/${encodeURIComponent(id)}`);
  },

  async promoteBookmarkToIncident(
    bookmarkId: string,
    payload?: { incidentId?: string; title?: string; severity?: string },
  ): Promise<PromoteBookmarkResponse> {
    const response = await apiClient.post<PromoteBookmarkResponse>(
      `/search/bookmarks/${encodeURIComponent(bookmarkId)}/promote-incident`,
      payload || {},
    );
    return response.data;
  },
};
