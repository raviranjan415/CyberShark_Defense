import React, { useEffect } from 'react';
import { BrowserRouter } from 'react-router-dom';
import { QueryClientProvider } from '@tanstack/react-query';
import { queryClient } from './providers/query-client';
import { AppRoutes } from '../routes/AppRoutes';
import { useAuthStore } from '../store/authStore';

export const App: React.FC = () => {
  const { initializeAuth } = useAuthStore();

  useEffect(() => {
    initializeAuth();

    // Listen for session expiration events dispatched by API client
    const handleSessionExpired = () => {
      useAuthStore.getState().logout();
    };
    window.addEventListener('cybershark_session_expired', handleSessionExpired);
    return () => {
      window.removeEventListener('cybershark_session_expired', handleSessionExpired);
    };
  }, [initializeAuth]);

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </QueryClientProvider>
  );
};
