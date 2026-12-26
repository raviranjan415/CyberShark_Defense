import { create } from 'zustand';
import { User, UserRole, Permission } from '../types';
import { authApi } from '../services/api/auth';
import {
  clearSessionTokens,
  getStoredAccessToken,
  getStoredRefreshToken,
  storeSessionTokens,
} from '../services/api/client';
import { socketService } from '../services/websocket/socketService';

interface AuthState {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
  initializeAuth: () => Promise<void>;
  syncPermissions: () => Promise<void>;
  login: (
    identifier: string,
    password?: string,
    mfaCode?: string,
    rememberDevice?: boolean,
  ) => Promise<void>;
  logout: () => Promise<void>;
  hasPermission: (permission: Permission) => boolean;
  hasRole: (roles: UserRole[]) => boolean;
  clearError: () => void;
}

const initialToken = typeof window !== 'undefined'
  ? getStoredAccessToken() || getStoredRefreshToken()
  : null;

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  isAuthenticated: !!initialToken,
  isLoading: !!initialToken,
  error: null,

  clearError: () => set({ error: null }),

  initializeAuth: async () => {
    const token = getStoredAccessToken() || getStoredRefreshToken();
    if (!token) {
      set({ user: null, isAuthenticated: false, isLoading: false });
      return;
    }
    try {
      set({ isLoading: true, error: null });
      const user = await authApi.getCurrentUser();
      set({ user, isAuthenticated: !!user, isLoading: false });
    } catch {
      clearSessionTokens();
      set({ user: null, isAuthenticated: false, isLoading: false });
    }
  },

  syncPermissions: async () => {
    const token = getStoredAccessToken() || getStoredRefreshToken();
    if (!token) return;
    try {
      const freshUser = await authApi.getCurrentUser();
      if (freshUser) {
        set({ user: freshUser, isAuthenticated: true });
      }
    } catch {
      // Keep current state on transient network jitter; 401/403 interceptor handles hard auth failures
    }
  },

  login: async (identifier: string, password?: string, mfaCode?: string, rememberDevice?: boolean) => {
    try {
      set({ isLoading: true, error: null });
      const session = await authApi.login({
        identifier,
        email: identifier,
        password,
        mfaCode,
        rememberDevice,
      });
      const accessTok = session.accessToken || session.token;
      if (accessTok) {
        storeSessionTokens(accessTok, session.refreshToken, Boolean(rememberDevice));
      }
      set({ user: session.user, isAuthenticated: true, isLoading: false, error: null });
    } catch (err: any) {
      let msg = 'Authentication failed';
      if (err.response?.data?.detail) {
        msg = err.response.data.detail;
      } else if (err.code === 'ERR_NETWORK' || err.message === 'Network Error') {
        msg = 'Network Error: Security Operations Gateway is currently unreachable. Start all services using npm run dev or start.bat.';
      } else if (err.message) {
        msg = err.message;
      }
      set({ error: msg, isLoading: false, isAuthenticated: false });
      throw new Error(msg);
    }
  },

  logout: async () => {
    try {
      await authApi.logout();
    } catch {
      // Clear local session even if server logout call encounters network failure
    } finally {
      clearSessionTokens();
      socketService.disconnect();
      sessionStorage.removeItem('cybershark_tenant_id');
      set({ user: null, isAuthenticated: false, error: null });
    }
  },

  hasPermission: (permission: Permission) => {
    const user = get().user;
    if (!user) return false;

    return user.permissions?.includes(permission) || false;
  },

  hasRole: (roles: UserRole[]) => {
    const user = get().user;
    if (!user) return false;
    return roles.includes(user.role);
  },
}));
