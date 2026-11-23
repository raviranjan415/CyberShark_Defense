import axios from 'axios';

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api/v1';
export const USE_MOCK_API = import.meta.env.VITE_USE_MOCK_API === 'true';
export const WS_URL = import.meta.env.VITE_WS_URL || '/ws';

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
    'X-Client-Platform': 'CyberShark-SOC-Console',
  },
  withCredentials: true, // Secure cookie support
});

// Request Interceptor: Attach bearer token if stored in memory/session
apiClient.interceptors.request.use(
  (config) => {
    const token = sessionStorage.getItem('cybershark_token') || localStorage.getItem('cybershark_token');
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    const tenantId = sessionStorage.getItem('cybershark_tenant_id');
    if (tenantId && config.headers) {
      config.headers['X-Tenant-ID'] = tenantId;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response Interceptor: Uniform error handling & session expiration interception
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      const url = error.config?.url || '';
      // Only dispatch session expiration for active sessions, NOT for login attempts
      if (!url.includes('/auth/login')) {
        window.dispatchEvent(new CustomEvent('cybershark_session_expired'));
      }
    }
    return Promise.reject(error);
  }
);
