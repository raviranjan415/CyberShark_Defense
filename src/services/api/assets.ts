import { apiClient, USE_MOCK_API } from './client';
import { Asset } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface InventoryModuleMetadata {
  moduleId: string;
  displayName: string;
  description: string;
  version: string;
  capabilities: string[];
}

export interface AssetInventoryData {
  moduleId: string;
  displayName: string;
  agentId?: string | null;
  engine_connected: boolean;
  engine_error?: string | null;
  os: Record<string, any>;
  hardware: Record<string, any>;
  packages: Array<Record<string, any>>;
  ports: Array<Record<string, any>>;
  processes: Array<Record<string, any>>;
  netiface: Array<Record<string, any>>;
  netaddr: Array<Record<string, any>>;
  hotfixes: Array<Record<string, any>>;
  summary: {
    packagesCount: number;
    portsCount: number;
    processesCount: number;
    netifaceCount: number;
    netaddrCount: number;
    hotfixesCount: number;
    exposedRiskPorts: number[];
  };
}

export interface AssetInventoryResponse {
  assetId: string;
  agentId?: string | null;
  hostname: string;
  engine_connected: boolean;
  engine_error?: string | null;
  computedRiskScore?: number;
  dynamicCriticality?: string;
  inventory: AssetInventoryData;
  modules: InventoryModuleMetadata[];
}

export interface FimRecord {
  path: string;
  type?: string;
  size?: number | null;
  md5?: string | null;
  sha1?: string | null;
  sha256?: string | null;
  owner?: string | null;
  group?: string | null;
  permissions?: string | null;
  modifiedAt?: string | null;
  changes?: number | null;
}

export interface AssetFimResponse {
  assetId: string;
  agentId?: string | null;
  engine_connected: boolean;
  engine_error?: string | null;
  total: number;
  records: FimRecord[];
}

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

  async getInventoryModules(): Promise<{ modules: InventoryModuleMetadata[]; total: number }> {
    if (USE_MOCK_API) {
      return { modules: [], total: 0 };
    }
    const response = await apiClient.get<{ modules: InventoryModuleMetadata[]; total: number }>(
      '/assets/inventory/modules'
    );
    return response.data;
  },

  async getAssetInventory(assetId: string): Promise<AssetInventoryResponse> {
    if (USE_MOCK_API) {
      return {
        assetId,
        hostname: assetId,
        engine_connected: false,
        engine_error: 'Demo mode active — live inventory disabled',
        inventory: {
          moduleId: 'syscollector',
          displayName: 'Endpoint System Collector',
          engine_connected: false,
          os: {},
          hardware: {},
          packages: [],
          ports: [],
          processes: [],
          netiface: [],
          netaddr: [],
          hotfixes: [],
          summary: {
            packagesCount: 0,
            portsCount: 0,
            processesCount: 0,
            netifaceCount: 0,
            netaddrCount: 0,
            hotfixesCount: 0,
            exposedRiskPorts: [],
          },
        },
        modules: [],
      };
    }
    const response = await apiClient.get<AssetInventoryResponse>(`/assets/${assetId}/inventory`);
    return response.data;
  },

  async getAssetFim(
    assetId: string,
    params?: { limit?: number; offset?: number; search?: string }
  ): Promise<AssetFimResponse> {
    if (USE_MOCK_API) {
      return {
        assetId,
        engine_connected: false,
        engine_error: 'Demo mode active — live FIM disabled',
        total: 0,
        records: [],
      };
    }
    const response = await apiClient.get<AssetFimResponse>(`/assets/${assetId}/fim`, { params });
    return response.data;
  },

  async triggerFimScan(assetId: string): Promise<{
    triggered: boolean;
    assetId: string;
    agentId?: string | null;
    engine_connected: boolean;
    engine_error?: string | null;
  }> {
    if (USE_MOCK_API) {
      return {
        triggered: false,
        assetId,
        engine_connected: false,
        engine_error: 'Demo mode active',
      };
    }
    const response = await apiClient.post(`/assets/${assetId}/fim/scan`);
    return response.data;
  },
};
