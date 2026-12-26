import { apiClient, USE_MOCK_API } from './client';
import { AIInvestigationReport, AISearchInterpretation } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface AIProviderConfig {
  id: string;
  orgId: string;
  providerType: 'openai' | 'gemini' | 'anthropic' | 'ollama' | 'private' | 'local' | string;
  displayName: string;
  modelName: string;
  modelVersion?: string;
  endpointUrl?: string | null;
  hasApiKey?: boolean;
  priority: number;
  isEnabled: boolean;
  isLocal: boolean;
  timeoutSeconds: number;
  maxTokens: number;
  healthStatus: 'HEALTHY' | 'DEGRADED' | 'OFFLINE' | 'UNCONFIGURED' | string;
  lastLatencyMs?: number | null;
  lastError?: string | null;
  lastCheckedAt?: string | null;
}

export interface AIPerformanceMetrics {
  orgId: string;
  datasetSplit: string;
  totalAlerts: number;
  confirmedTruePositives: number;
  confirmedFalsePositives: number;
  confirmedTrueNegatives: number;
  evaluatedFalseNegatives: number;
  insufficientEvidence: number;
  requiresHumanReview: number;
  precision: number | string;
  recall: number | string;
  specificity: number | string;
  falsePositiveRate: number | string;
  falseNegativeRate: number | string;
  f1Score: number | string;
  accuracy: number | string;
  abstentionRate?: number | string;
  analystInvestigationTimeSeconds?: number | string | null;
  aiAssistedInvestigationTimeSeconds?: number | string | null;
  estimatedTimeSavedSeconds?: number | string | null;
  estimatedTimeSavedPercent?: number | string | null;
  modelDisagreementRate: number | string;
  aiResponseLatencyMs?: number | string | null;
  aiProcessingCostUsd?: number;
  totalTokens?: number;
  totalAiCalls?: number;
  cacheHitCount?: number;
  fallbackCount?: number;
  evidenceCitationAccuracy: number | string;
  modelDriftIndicators?: {
    status: string;
    driftDetected: boolean;
    f1Delta?: number | null;
    tuningF1?: number | string;
    holdoutF1?: number | string;
  };
}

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

  async getProviders(): Promise<AIProviderConfig[]> {
    const response = await apiClient.get<{ providers?: AIProviderConfig[] } | AIProviderConfig[]>('/ai/providers');
    const data = response.data;
    return Array.isArray(data) ? data : (data?.providers || []);
  },

  async upsertProvider(payload: {
    providerType: string;
    displayName: string;
    modelName: string;
    modelVersion?: string;
    endpointUrl?: string;
    apiKey?: string;
    priority?: number;
    isEnabled?: boolean;
    timeoutSeconds?: number;
    maxTokens?: number;
  }): Promise<AIProviderConfig> {
    const response = await apiClient.post<AIProviderConfig>('/ai/providers', payload);
    return response.data;
  },

  async deleteProvider(providerId: string): Promise<void> {
    await apiClient.delete(`/ai/providers/${encodeURIComponent(providerId)}`);
  },

  async checkProviderHealth(providerId: string): Promise<{ provider: AIProviderConfig; health: Record<string, any> }> {
    const response = await apiClient.post(`/ai/providers/${encodeURIComponent(providerId)}/health`, {});
    return response.data;
  },

  async redactPreview(payload: Record<string, any>): Promise<{ redacted: Record<string, any> }> {
    const response = await apiClient.post('/ai/redact-preview', { payload });
    return response.data;
  },

  async getUsageMetrics(): Promise<Record<string, any>> {
    const response = await apiClient.get('/ai/usage');
    return response.data;
  },

  async getEvaluation(datasetSplit?: string): Promise<{ samples: any[]; metrics: AIPerformanceMetrics }> {
    const response = await apiClient.get('/ai/evaluation', { params: datasetSplit ? { datasetSplit } : undefined });
    return response.data;
  },

  async addEvaluationSample(payload: {
    datasetSplit: 'tuning' | 'holdout';
    groundTruthLabel: string;
    predictedLabel: string;
    evaluationCategory?: string;
    eventId?: string;
    alertId?: string;
    analystTimeSeconds?: number;
    aiTimeSeconds?: number;
    notes?: string;
  }): Promise<any> {
    const response = await apiClient.post('/ai/evaluation/samples', payload);
    return response.data;
  },

  async getAiPerformance(datasetSplit?: string): Promise<AIPerformanceMetrics> {
    const response = await apiClient.get<AIPerformanceMetrics>('/ai/performance', {
      params: datasetSplit ? { datasetSplit } : undefined,
    });
    return response.data;
  },

  async listDatasets(): Promise<{ datasets: any[]; promotions: any[] }> {
    const response = await apiClient.get('/ai/evaluation/datasets');
    return response.data;
  },

  async createDatasetSnapshot(payload: { name: string; version: string; datasetSplit: string }): Promise<any> {
    const response = await apiClient.post('/ai/evaluation/datasets', payload);
    return response.data;
  },

  async compareCandidateModel(payload: { candidateVersion: string; baselineVersion: string; datasetId?: string }): Promise<any> {
    const response = await apiClient.post('/ai/evaluation/compare', payload);
    return response.data;
  },

  async approvePromotion(promotionId: string, note = ''): Promise<any> {
    const response = await apiClient.post(`/ai/models/${encodeURIComponent(promotionId)}/approve`, { note });
    return response.data;
  },

  async rollbackPromotion(promotionId: string, note = ''): Promise<any> {
    const response = await apiClient.post(`/ai/models/${encodeURIComponent(promotionId)}/rollback`, { note });
    return response.data;
  },
};
