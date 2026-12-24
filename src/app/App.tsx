import React, { useEffect } from 'react';
import { BrowserRouter } from 'react-router-dom';
import { QueryClientProvider } from '@tanstack/react-query';
import { queryClient } from './providers/query-client';
import { AppRoutes } from '../routes/AppRoutes';
import { authApi } from '../services/api/auth';
import { useSoarStore } from '../store/soarStore';
import { useLiveStreamStore } from '../store/liveStreamStore';
import { useNotificationStore } from '../store/notificationStore';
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

  useEffect(() => {
    const clearData = () => {
      queryClient.clear();
      useSoarStore.setState(useSoarStore.getInitialState());
      useLiveStreamStore.setState(useLiveStreamStore.getInitialState());
      useNotificationStore.setState(useNotificationStore.getInitialState());
    };
    const unsubscribe = useAuthStore.subscribe((state, prev) => {
      if (prev.user?.id !== state.user?.id) clearData();
    });
    const sync = async () => {
      const old = useAuthStore.getState().user;
      if (!old) return;
      try {
        const user = await authApi.getCurrentUser();
        if (old !== useAuthStore.getState().user) return;
        if (
          user.role !== old.role ||
          user.id !== old.id ||
          JSON.stringify(user.permissions) !== JSON.stringify(old.permissions)
        ) {
          clearData();
          window.location.reload();
        }
      } catch (err: any) {
        if (err.response?.status === 403 && old === useAuthStore.getState().user)
          await useAuthStore.getState().logout();
      }
    };
    const timer = window.setInterval(sync, 20000);
    window.addEventListener('focus', sync);
    return () => {
      clearInterval(timer);
      unsubscribe();
      window.removeEventListener('focus', sync);
    };
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </QueryClientProvider>
  );
};
