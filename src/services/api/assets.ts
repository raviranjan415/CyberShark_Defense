import { apiClient, USE_MOCK_API } from './client';
import { Asset } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export const assetsApi = {
  async getAssets(): Promise<Asset[]> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return [...mockStateStore.assets];
    }
    const response = await apiClient.get<Asset[]>('/assets');
    return response.data;
  },

  async getAssetById(id: string): Promise<Asset | null> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return mockStateStore.assets.find((a) => a.id === id || a.hostname === id) || null;
    }
    const response = await apiClient.get<Asset>(`/assets/${id}`);
    return response.data;
  },
};
