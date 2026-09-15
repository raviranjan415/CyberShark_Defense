import { apiClient, USE_MOCK_API } from './client';
import { AIInvestigationReport, AISearchInterpretation } from '../../types';
import { mockStateStore } from '../mock/mockStore';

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

  async executeAISearch(query: string): Promise<AISearchInterpretation> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 350));
      return mockStateStore.performAISearch(query);
    }
    const response = await apiClient.post<AISearchInterpretation>('/ai/search', { query });
    return response.data;
  },
};
