import { create } from 'zustand';
import { SecurityEvent, WSConnectionStatus } from '../types';
import { MOCK_INITIAL_EVENTS } from '../mocks/mockData';
import { USE_MOCK_API } from '../services/api/client';
import { socketService } from '../services/websocket/socketService';

interface LiveStreamState {
  events: SecurityEvent[];
  wsStatus: WSConnectionStatus;
  currentEps: number;
  isPaused: boolean;
  autoScroll: boolean;
  selectedEvent: SecurityEvent | null;
  drawerOpen: boolean;
  setWsStatus: (status: WSConnectionStatus) => void;
  setCurrentEps: (eps: number) => void;
  addEvent: (event: SecurityEvent) => void;
  togglePause: () => void;
  setAutoScroll: (autoScroll: boolean) => void;
  openEventDrawer: (event: SecurityEvent) => void;
  closeEventDrawer: () => void;
  clearEvents: () => void;
}

export const useLiveStreamStore = create<LiveStreamState>((set, get) => ({
  events: USE_MOCK_API ? [...MOCK_INITIAL_EVENTS] : [],
  wsStatus: 'OFFLINE',
  currentEps: 0,
  isPaused: false,
  autoScroll: true,
  selectedEvent: null,
  drawerOpen: false,

  setWsStatus: (wsStatus: WSConnectionStatus) => set({ wsStatus }),
  setCurrentEps: (currentEps: number) => set({ currentEps }),

  addEvent: (event: SecurityEvent) => {
    if (get().isPaused) return;
    set((state) => ({
      events: [event, ...state.events.slice(0, 199)], // keep 200 high-performance bounded
    }));
  },

  togglePause: () => {
    const next = !get().isPaused;
    socketService.setPaused(next);
    set({ isPaused: next });
  },

  setAutoScroll: (autoScroll: boolean) => set({ autoScroll }),

  openEventDrawer: (event: SecurityEvent) => {
    set({ selectedEvent: event, drawerOpen: true });
  },

  closeEventDrawer: () => {
    set({ drawerOpen: false });
  },

  clearEvents: () => {
    set({ events: [] });
  },
}));
