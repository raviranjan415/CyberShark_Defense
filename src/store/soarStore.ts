import { create } from 'zustand';
import { SOARActionRequest } from '../types';
import { MOCK_SOAR_ACTIONS } from '../mocks/mockData';
import { USE_MOCK_API } from '../services/api/client';
import { soarApi } from '../services/api/soar';

interface SoarState {
  actions: SOARActionRequest[];
  activeModalAction: SOARActionRequest | null;
  isApprovalModalOpen: boolean;
  isLoading: boolean;
  fetchActions: () => Promise<void>;
  openApprovalModal: (action: SOARActionRequest) => void;
  closeApprovalModal: () => void;
  approveAction: (actionId: string, approverName: string) => Promise<void>;
  rejectAction: (actionId: string, rejectorName: string) => Promise<void>;
}

export const useSoarStore = create<SoarState>((set, get) => ({
  actions: USE_MOCK_API ? [...MOCK_SOAR_ACTIONS] : [],
  activeModalAction: null,
  isApprovalModalOpen: false,
  isLoading: false,

  fetchActions: async () => {
    try {
      set({ isLoading: true });
      const actions = await soarApi.getActionRequests();
      set({ actions, isLoading: false });
    } catch {
      set({ isLoading: false });
    }
  },

  openApprovalModal: (action: SOARActionRequest) => {
    set({ activeModalAction: action, isApprovalModalOpen: true });
  },

  closeApprovalModal: () => {
    set({ activeModalAction: null, isApprovalModalOpen: false });
  },

  approveAction: async (actionId: string, approverName: string) => {
    try {
      set({ isLoading: true });
      const updated = await soarApi.approveAction(actionId, approverName);
      if (updated) {
        set((state) => ({
          actions: state.actions.map((a) => (a.id === actionId ? updated : a)),
          activeModalAction: updated,
          isLoading: false,
        }));
      }
    } catch {
      set({ isLoading: false });
    }
  },

  rejectAction: async (actionId: string, rejectorName: string) => {
    try {
      set({ isLoading: true });
      const updated = await soarApi.rejectAction(actionId, rejectorName);
      if (updated) {
        set((state) => ({
          actions: state.actions.map((a) => (a.id === actionId ? updated : a)),
          activeModalAction: updated,
          isLoading: false,
        }));
      }
    } catch {
      set({ isLoading: false });
    }
  },
}));
