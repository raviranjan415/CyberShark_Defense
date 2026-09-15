import React from 'react';
import { useNotificationStore } from '../../store/notificationStore';
import { Drawer } from '../ui/Drawer';
import { Button } from '../ui/Button';
import { SeverityBadge } from '../security/SeverityBadge';
import { formatTimeOnly } from '../../utils/formatters';
import { Link } from 'react-router-dom';
import { Bell, CheckCheck, Trash2, ArrowRight } from 'lucide-react';
import { cn } from '../../utils/cn';

export const NotificationCenter: React.FC = () => {
  const {
    notifications,
    unreadCount,
    isOpen,
    setIsOpen,
    markAsRead,
    markAllAsRead,
    clearAll,
  } = useNotificationStore();

  return (
    <Drawer
      isOpen={isOpen}
      onClose={() => setIsOpen(false)}
      title={
        <div className="flex items-center gap-2">
          <Bell className="w-4 h-4 text-cyan-400" />
          <span className="font-semibold text-sm text-slate-100">
            SOC NOTIFICATION CENTER
          </span>
          {unreadCount > 0 && (
            <span className="text-[10px] font-mono px-1.5 py-0.2 bg-red-500 text-white rounded-full font-bold">
              {unreadCount}
            </span>
          )}
        </div>
      }
      subtitle="Real-time alert dispatch from WebSocket stream & SOAR pipeline"
      width="md"
    >
      <div className="flex flex-col h-full space-y-4">
        {/* Actions bar */}
        <div className="flex items-center justify-between border-b border-[#182235] pb-3">
          <Button
            variant="ghost"
            size="xs"
            onClick={markAllAsRead}
            disabled={unreadCount === 0}
            leftIcon={<CheckCheck className="w-3.5 h-3.5" />}
          >
            Mark All Read
          </Button>

          <Button
            variant="ghost"
            size="xs"
            onClick={clearAll}
            disabled={notifications.length === 0}
            leftIcon={<Trash2 className="w-3.5 h-3.5" />}
            className="text-slate-400 hover:text-red-400"
          >
            Clear All
          </Button>
        </div>

        {/* Notifications list */}
        <div className="space-y-2.5 flex-1 overflow-y-auto pr-1">
          {notifications.length === 0 ? (
            <div className="flex flex-col items-center justify-center p-8 text-center text-slate-500">
              <Bell className="w-8 h-8 stroke-1 mb-2 opacity-40" />
              <p className="text-xs font-mono">No security notifications.</p>
            </div>
          ) : (
            notifications.map((notif) => (
              <div
                key={notif.id}
                onClick={() => markAsRead(notif.id)}
                className={cn(
                  'p-3 rounded-lg border transition-all relative flex flex-col gap-1.5',
                  notif.read
                    ? 'bg-[#090e18] border-[#182235] opacity-75'
                    : 'bg-[#0e1526] border-[#23334d] shadow-sm'
                )}
              >
                {!notif.read && (
                  <span className="absolute top-3 right-3 w-2 h-2 rounded-full bg-cyan-400" />
                )}

                <div className="flex items-center gap-2">
                  <SeverityBadge severity={notif.severity} size="xs" />
                  <span className="text-[10px] font-mono text-slate-400">
                    {formatTimeOnly(notif.timestamp)}
                  </span>
                </div>

                <h4 className="text-xs font-semibold text-slate-200 mt-0.5">{notif.title}</h4>
                <p className="text-xs text-slate-400">{notif.message}</p>

                {notif.linkUrl && (
                  <Link
                    to={notif.linkUrl}
                    onClick={() => setIsOpen(false)}
                    className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-400 hover:text-cyan-300 mt-1"
                  >
                    <span>Investigate Entity</span>
                    <ArrowRight className="w-3 h-3" />
                  </Link>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </Drawer>
  );
};
