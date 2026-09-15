import { create } from 'zustand';

export type TimeRangeOption = '15m' | '1h' | '24h' | '7d' | 'custom';

interface UIState {
  sidebarCollapsed: boolean;
  mobileMenuOpen: boolean;
  globalSearchOpen: boolean;
  timeRange: TimeRangeOption;
  densityMode: 'compact' | 'dense' | 'comfortable';
  contextualAiPanelOpen: boolean;
  toggleSidebar: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  setMobileMenuOpen: (open: boolean) => void;
  setGlobalSearchOpen: (open: boolean) => void;
  setTimeRange: (range: TimeRangeOption) => void;
  setDensityMode: (mode: 'compact' | 'dense' | 'comfortable') => void;
  toggleContextualAi: () => void;
}

export const useUIStore = create<UIState>((set) => ({
  sidebarCollapsed: false,
  mobileMenuOpen: false,
  globalSearchOpen: false,
  timeRange: '24h',
  densityMode: 'dense',
  contextualAiPanelOpen: false,

  toggleSidebar: () => set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed })),
  setSidebarCollapsed: (sidebarCollapsed: boolean) => set({ sidebarCollapsed }),
  setMobileMenuOpen: (mobileMenuOpen: boolean) => set({ mobileMenuOpen }),
  setGlobalSearchOpen: (globalSearchOpen: boolean) => set({ globalSearchOpen }),
  setTimeRange: (timeRange: TimeRangeOption) => set({ timeRange }),
  setDensityMode: (densityMode: 'compact' | 'dense' | 'comfortable') => set({ densityMode }),
  toggleContextualAi: () => set((state) => ({ contextualAiPanelOpen: !state.contextualAiPanelOpen })),
}));
