import {
  apiClient,
  USE_MOCK_API,
  storeSessionTokens,
  clearSessionTokens,
  getStoredRefreshToken,
} from './client';
import { User, AuthSession } from '../../types';
import { mockStateStore } from '../mock/mockStore';

export interface LoginCredentials {
  email: string;
  password?: string;
  identifier?: string;
  mfaCode?: string;
  rememberDevice?: boolean;
}

export interface RegisterData {
  name: string;
  email: string;
  password?: string;
  department: string;
}

export const authApi = {
  async login(credentials: LoginCredentials): Promise<AuthSession> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 400));
      const user = mockStateStore.users.find(
        (u) => u.email.toLowerCase() === credentials.email.toLowerCase()
      ) || mockStateStore.users[0];

      const session: AuthSession = {
        user,
        token: `mock_jwt_${user.id}_${Date.now()}`,
        expiresAt: new Date(Date.now() + 8 * 3600 * 1000).toISOString(),
      };
      storeSessionTokens(session.token, null, Boolean(credentials.rememberDevice));
      return session;
    }
    const response = await apiClient.post<AuthSession>('/auth/login', credentials);
    const accessTok = response.data?.accessToken || response.data?.token;
    if (accessTok) {
      storeSessionTokens(accessTok, response.data?.refreshToken, Boolean(credentials.rememberDevice));
    }
    return response.data;
  },

  async register(data: RegisterData): Promise<AuthSession> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 500));
      const newUser: User = {
        id: `USR-${(mockStateStore.users.length + 1).toString().padStart(3, '0')}`,
        name: data.name,
        email: data.email,
        role: 'L1_ANALYST',
        department: data.department || 'SOC Operations',
        lastLogin: new Date().toISOString(),
        status: 'ACTIVE',
        permissions: ['VIEW_ALERTS', 'VIEW_LOGS', 'BASIC_AI_QUERY'],
      };
      mockStateStore.users.push(newUser);
      const session: AuthSession = {
        user: newUser,
        token: `mock_jwt_${newUser.id}_${Date.now()}`,
        expiresAt: new Date(Date.now() + 8 * 3600 * 1000).toISOString(),
      };
      storeSessionTokens(session.token);
      return session;
    }
    const response = await apiClient.post<AuthSession>('/auth/register', data);
    const accessTok = response.data?.accessToken || response.data?.token;
    if (accessTok) {
      storeSessionTokens(accessTok, response.data?.refreshToken);
    }
    return response.data;
  },

  async getCurrentUser(): Promise<User> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      const token = sessionStorage.getItem('cybershark_token');
      if (token) {
        const userId = token.split('_')[2];
        const found = mockStateStore.users.find((u) => u.id === userId);
        if (found) return found;
      }
      return mockStateStore.users[0];
    }
    const response = await apiClient.get<User>('/auth/me');
    return response.data;
  },

  async logout(): Promise<void> {
    const refreshToken = getStoredRefreshToken();
    try {
      if (!USE_MOCK_API) {
        await apiClient.post('/auth/logout', refreshToken ? { refreshToken } : {});
      }
    } finally {
      clearSessionTokens();
    }
  },

  async requestPasswordReset(email: string): Promise<{ success: boolean; message: string }> {
    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 400));
      return {
        success: true,
        message: `Password reset verification token dispatched to ${email}`,
      };
    }
    const response = await apiClient.post('/auth/forgot-password', { email });
    return response.data;
  },
};
