import { apiClient, USE_MOCK_API } from './client';
import { AIInvestigationReport, AISearchInterpretation } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface AISearchResponse extends AISearchInterpretation {
  generatedCsql?: string;
  generated_csql?: string;
  csqlValid?: boolean;
  explanation?: string;
  answer?: string;
  interpreted_intent?: string;
  query_plan?: Record<string, any>;
  compiledDsl?: Record<string, any>;
  indexer_connected?: boolean;
  indexer_error?: string | null;
  facets?: Record<string, Array<{ value?: string; key?: string; count: number }>>;
  histogram?: Array<{ start?: string; timestamp?: string; count: number; critical?: number; high?: number }>;
  matching_events?: Array<Record<string, any>>;
  aggregatedResults?: Array<Record<string, any>>;
  records_examined?: number;
  executionTimeMs?: number;
}

export const aiApi = {
  async askAIAnalyst(query: string): Promise<AIInvestigationReport> {
    if (USE_MOCK_API) {
      // Simulate realistic AI reasoning latency (600ms)
      await new Promise((r) => setTimeout(r, 600));
      return mockStateStore.generateAIInvestigation(query);
    }
    const response = await apiClient.post<AIInvestigationReport>('/ai/investigate', { query });
    return response.data;
  },

  async executeAISearch(query: string): Promise<AISearchResponse> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 350));
      return mockStateStore.performAISearch(query);
    }
    const response = await apiClient.post<AISearchResponse>('/ai/search', { query });
    return response.data;
  },
};
