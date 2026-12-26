import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios';

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api/v1';
export const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === 'true';
export const USE_MOCK_API = DEMO_MODE;
export const WS_URL = import.meta.env.VITE_WS_URL || '/ws';

export const TOKEN_KEY = 'cybershark_token';
export const REFRESH_TOKEN_KEY = 'cybershark_refresh_token';

export function getStoredAccessToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY);
}

export function getStoredRefreshToken(): string | null {
  return sessionStorage.getItem(REFRESH_TOKEN_KEY) || localStorage.getItem(REFRESH_TOKEN_KEY);
}

export function storeSessionTokens(accessToken: string, refreshToken?: string | null, persist = false) {
  sessionStorage.setItem(TOKEN_KEY, accessToken);
  if (persist || localStorage.getItem(TOKEN_KEY)) {
    localStorage.setItem(TOKEN_KEY, accessToken);
  }
  if (refreshToken) {
    sessionStorage.setItem(REFRESH_TOKEN_KEY, refreshToken);
    if (persist || localStorage.getItem(REFRESH_TOKEN_KEY)) {
      localStorage.setItem(REFRESH_TOKEN_KEY, refreshToken);
    }
  }
}

export function clearSessionTokens() {
  sessionStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(REFRESH_TOKEN_KEY);
  localStorage.removeItem(REFRESH_TOKEN_KEY);
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
    'X-Client-Platform': 'CyberShark-SOC-Console',
  },
  withCredentials: true,
});

// Single-flight refresh queue so concurrent 401 calls share one /auth/refresh request
let isRefreshing = false;
let refreshSubscribers: Array<{
  resolve: (token: string) => void;
  reject: (err: unknown) => void;
}> = [];

function flushRefreshQueue(err: unknown, newToken: string | null) {
  refreshSubscribers.forEach((sub) => {
    if (err || !newToken) {
      sub.reject(err);
    } else {
      sub.resolve(newToken);
    }
  });
  refreshSubscribers = [];
}

// Request Interceptor: Attach bearer token if stored in memory/session
apiClient.interceptors.request.use(
  (config) => {
    const token = getStoredAccessToken();
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    const tenantId = sessionStorage.getItem('cybershark_tenant_id');
    if (tenantId && config.headers && /^\/users(?:\/|$)/.test(config.url || '')) {
      config.headers['X-Tenant-ID'] = tenantId;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

interface RetryableConfig extends InternalAxiosRequestConfig {
  _retry?: boolean;
}

// Response Interceptor: Transparent access-token refresh & queued replay on 401
apiClient.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    const originalRequest = error.config as RetryableConfig | undefined;
    const statusCode = error.response?.status;
    const reqUrl = originalRequest?.url || '';

    const isAuthMutation =
      reqUrl.includes('/auth/login') ||
      reqUrl.includes('/auth/register') ||
      reqUrl.includes('/auth/refresh');

    if (statusCode === 403 && !isAuthMutation) {
      window.dispatchEvent(new CustomEvent('cybershark:permission_sync_required'));
    }

    if (statusCode === 401 && originalRequest && !originalRequest._retry && !isAuthMutation) {
      const refreshToken = getStoredRefreshToken();
      if (!refreshToken) {
        clearSessionTokens();
        window.dispatchEvent(new CustomEvent('cybershark_session_expired'));
        return Promise.reject(error);
      }

      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          refreshSubscribers.push({
            resolve: (newToken: string) => {
              if (originalRequest.headers) {
                originalRequest.headers.Authorization = `Bearer ${newToken}`;
              }
              resolve(apiClient(originalRequest));
            },
            reject,
          });
        });
      }

      originalRequest._retry = true;
      isRefreshing = true;

      try {
        const refreshResp = await axios.post(
          `${API_BASE_URL}/auth/refresh`,
          { refreshToken },
          {
            timeout: 15000,
            withCredentials: true,
            headers: { 'Content-Type': 'application/json' },
          }
        );
        const newAccess = refreshResp.data?.accessToken || refreshResp.data?.token;
        const newRefresh = refreshResp.data?.refreshToken;
        if (!newAccess) {
          throw new Error('No access token returned by /auth/refresh');
        }
        storeSessionTokens(newAccess, newRefresh);
        window.dispatchEvent(new CustomEvent('cybershark_token_refreshed', { detail: { token: newAccess } }));
        flushRefreshQueue(null, newAccess);

        if (originalRequest.headers) {
          originalRequest.headers.Authorization = `Bearer ${newAccess}`;
        }
        return apiClient(originalRequest);
      } catch (refreshErr) {
        flushRefreshQueue(refreshErr, null);
        clearSessionTokens();
        window.dispatchEvent(new CustomEvent('cybershark_session_expired'));
        return Promise.reject(refreshErr);
      } finally {
        isRefreshing = false;
      }
    }

    return Promise.reject(error);
  }
);
