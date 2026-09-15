import React, { useEffect } from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { TopHeader } from './TopHeader';
import { GlobalSearchModal } from './GlobalSearchModal';
import { NotificationCenter } from './NotificationCenter';
import { SOARApprovalModal } from '../soar/SOARApprovalModal';
import { useSoarStore } from '../../store/soarStore';
import { socketService } from '../../services/websocket/socketService';
import { useLiveStreamStore } from '../../store/liveStreamStore';
import { useNotificationStore } from '../../store/notificationStore';
import { NotificationItem, Severity } from '../../types';

export const AppShell: React.FC = () => {
  const {
    activeModalAction,
    isApprovalModalOpen,
    closeApprovalModal,
    approveAction,
    rejectAction,
  } = useSoarStore();

  const { setWsStatus, setCurrentEps, addEvent } = useLiveStreamStore();
  const { addNotification } = useNotificationStore();

  // Initialize WebSocket Lifecycle & Subscriptions
  useEffect(() => {
    // Subscribe to status changes
    const unsubStatus = socketService.subscribeStatus((status) => {
      setWsStatus(status);
    });

    // Subscribe to incoming messages
    const unsubMsg = socketService.subscribeMessage((msg) => {
      if (msg.type === 'new_event' && msg.payload?.event) {
        addEvent(msg.payload.event as never);
      } else if (msg.type === 'eps_pulse' && typeof msg.payload?.eps === 'number') {
        setCurrentEps(msg.payload.eps);
      } else if (msg.type === 'approval_required' || msg.type === 'new_alert') {
        const notif: NotificationItem = {
          id: `NOTIF-${Date.now()}`,
          type: 'SOAR_APPROVAL_REQUIRED',
          title: (msg.payload?.title as string) || 'High Priority SOC Alert',
          message: (msg.payload?.message as string) || 'Automated detection triggered response request.',
          timestamp: new Date().toISOString(),
          severity: 'critical' as Severity,
          read: false,
          linkUrl: '/ai-soar',
        };
        addNotification(notif);
      }
    });

    // Initiate connection
    socketService.connect();

    return () => {
      unsubStatus();
      unsubMsg();
    };
  }, [setWsStatus, setCurrentEps, addEvent, addNotification]);

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#070b14] text-slate-200">
      {/* Persistent Left Sidebar */}
      <Sidebar />

      {/* Main Workspace Column */}
      <div className="flex-1 flex flex-col min-w-0 h-screen overflow-hidden">
        {/* Top Header */}
        <TopHeader />

        {/* Dynamic Page Outlet */}
        <main className="flex-1 overflow-y-auto overflow-x-hidden p-4 lg:p-6 bg-grid-pattern">
          <Outlet />
        </main>
      </div>

      {/* Global Modals & Drawers */}
      <GlobalSearchModal />
      <NotificationCenter />
      <SOARApprovalModal
        isOpen={isApprovalModalOpen}
        onClose={closeApprovalModal}
        action={activeModalAction}
        onApprove={approveAction}
        onReject={rejectAction}
      />
    </div>
  );
};
