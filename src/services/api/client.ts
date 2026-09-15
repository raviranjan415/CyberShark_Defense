import axios from 'axios';

export const API_BASE_URL = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL) || 'http://localhost:8080/api/v1';
export const USE_MOCK_API = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_USE_MOCK_API) !== 'false';
export const WS_URL = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_WS_URL) || 'ws://localhost:8080/ws';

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
    return config;
  },
  (error) => Promise.reject(error)
);

// Response Interceptor: Uniform error handling & session expiration interception
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      // Session expired or invalid credentials
      window.dispatchEvent(new CustomEvent('cybershark_session_expired'));
    }
    return Promise.reject(error);
  }
);
