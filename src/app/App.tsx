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
import { socketService } from '../services/websocket/socketService';

export const App: React.FC = () => {
  const { initializeAuth } = useAuthStore();
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated);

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
    if (isAuthenticated) {
      socketService.connect();
    } else {
      socketService.disconnect();
    }
  }, [isAuthenticated]);

  useEffect(() => {
    const clearData = () => {
      queryClient.clear();
      useSoarStore.setState(useSoarStore.getInitialState());
      useLiveStreamStore.setState(useLiveStreamStore.getInitialState());
      useNotificationStore.setState(useNotificationStore.getInitialState());
      window.dispatchEvent(new CustomEvent('cybershark:clear_restricted_cache'));
    };
    const unsubscribe = useAuthStore.subscribe((state, prev) => {
      if (prev.user?.id !== state.user?.id) clearData();
    });
    let syncInFlight = false;
    const sync = async () => {
      const old = useAuthStore.getState().user;
      if (!old || syncInFlight) return;
      syncInFlight = true;
      try {
        const user = await authApi.getCurrentUser();
        if (old !== useAuthStore.getState().user) return;
        const oldPerms = [...(old.permissions || [])].sort();
        const newPerms = [...(user.permissions || [])].sort();
        if (
          user.role !== old.role ||
          user.id !== old.id ||
          user.status !== old.status ||
          JSON.stringify(newPerms) !== JSON.stringify(oldPerms)
        ) {
          clearData();
          useAuthStore.setState({ user });
        }
      } catch (err: any) {
        if ((err.response?.status === 403 || err.response?.status === 401) && old === useAuthStore.getState().user) {
          clearData();
          await useAuthStore.getState().logout();
        }
      } finally {
        syncInFlight = false;
      }
    };
    const timer = window.setInterval(sync, 20000);
    window.addEventListener('focus', sync);
    window.addEventListener('cybershark:permission_sync_required', sync);
    return () => {
      clearInterval(timer);
      unsubscribe();
      window.removeEventListener('focus', sync);
      window.removeEventListener('cybershark:permission_sync_required', sync);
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
