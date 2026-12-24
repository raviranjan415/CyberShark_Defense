import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import { useLiveStreamStore } from '../../store/liveStreamStore';
import { useNotificationStore } from '../../store/notificationStore';
import { useUIStore, TimeRangeOption } from '../../store/uiStore';
import { formatEps } from '../../utils/formatters';
import { USE_MOCK_API } from '../../services/api/client';
import { systemHealthApi } from '../../services/api/engine';
import { collaborationApi } from '../../services/api/collaboration';
import { UserRole } from '../../types';
import {
  Search,
  Bell,
  Radio,
  Clock,
  LogOut,
  UserCheck,
  ChevronDown,
  Sparkles,
  AlertCircle,
  Menu,
  Activity,
  MessageSquare,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const TopHeader: React.FC = () => {
  const navigate = useNavigate();
  const { user, logout } = useAuthStore();
  const { wsStatus, currentEps } = useLiveStreamStore();
  const { unreadCount, toggleOpen: toggleNotifications } = useNotificationStore();
  const {
    timeRange,
    setTimeRange,
    setGlobalSearchOpen,
    setMobileMenuOpen,
    mobileMenuOpen,
  } = useUIStore();

  const [roleDropdownOpen, setRoleDropdownOpen] = useState(false);

  const { data: sysHealth, isError: sysHealthError } = useQuery({
    queryKey: ['topheader-system-health'],
    queryFn: () => systemHealthApi.getSystemHealth(),
    enabled: !USE_MOCK_API,
    refetchInterval: 15000,
    retry: false,
  });

  const { data: chatUnreadData } = useQuery({
    queryKey: ['topheader-soc-chat-unread'],
    queryFn: () => collaborationApi.getUnreadCount(),
    enabled: !USE_MOCK_API,
    refetchInterval: 15000,
    retry: false,
  });
  const chatUnreadCount = chatUnreadData?.totalUnread ?? 0;

  const engineConnected = Boolean(sysHealth?.components?.cybersharkEngine?.engine_connected);
  const indexerConnected = Boolean(
    sysHealth?.components?.cybersharkIndexer?.connected ?? sysHealth?.components?.opensearch?.connected
  );

  const renderEngineIndexerBadge = () => {
    if (USE_MOCK_API) return null;

    if (sysHealthError) {
      return (
        <button
          onClick={() => navigate('/system-health')}
          title="System health check failed — click to inspect diagnostics"
          className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-red-950/60 hover:bg-red-900/60 border border-red-700/80 rounded text-[11px] font-mono font-bold text-red-300 transition-colors"
        >
          <Activity className="w-3 h-3 text-red-400" />
          <span>ENGINE / INDEXER OFFLINE</span>
        </button>
      );
    }

    if (!sysHealth) {
      return (
        <button
          onClick={() => navigate('/system-health')}
          title="Checking Engine & Indexer health"
          className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-[11px] font-mono text-slate-400 transition-colors"
        >
          <Activity className="w-3 h-3 animate-pulse text-cyan-400" />
          <span>CHECKING STACK</span>
        </button>
      );
    }

    const bothOnline = engineConnected && indexerConnected && sysHealth?.status !== 'DEGRADED';
    const bothOffline = !engineConnected && !indexerConnected;

    if (bothOnline) {
      return (
        <button
          onClick={() => navigate('/system-health')}
          title="CyberShark Engine & Indexer Online — view System Health"
          className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-emerald-950/60 hover:bg-emerald-900/60 border border-emerald-600/60 rounded text-[11px] font-mono font-bold text-emerald-300 transition-colors"
        >
          <span className="w-2 h-2 rounded-full bg-emerald-400" />
          <span>ENGINE / INDEXER ONLINE</span>
        </button>
      );
    }

    if (bothOffline) {
      return (
        <button
          onClick={() => navigate('/system-health')}
          title="CyberShark Engine and Indexer offline — click to inspect System Health"
          className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-red-950/60 hover:bg-red-900/60 border border-red-700/80 rounded text-[11px] font-mono font-bold text-red-300 transition-colors"
        >
          <span className="w-2 h-2 rounded-full bg-red-400" />
          <span>ENGINE / INDEXER OFFLINE</span>
        </button>
      );
    }

    return (
      <button
        onClick={() => navigate('/system-health')}
        title={`Engine: ${engineConnected ? 'Online' : 'Offline'} | Indexer: ${indexerConnected ? 'Online' : 'Offline'}`}
        className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-amber-950/60 hover:bg-amber-900/60 border border-amber-700/80 rounded text-[11px] font-mono font-bold text-amber-300 transition-colors"
      >
        <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
        <span>STACK DEGRADED</span>
      </button>
    );
  };

  const getWsStatusBadge = () => {
    switch (wsStatus) {
      case 'LIVE':
        return (
          <div className="flex items-center gap-2 px-2.5 py-1 bg-cyan-950/60 border border-cyan-800/80 rounded font-mono text-xs">
            <span className="w-2 h-2 rounded-full bg-cyan-400 live-indicator" />
            <span className="font-bold text-cyan-300">LIVE</span>
            <span className="text-slate-400 text-[11px] border-l border-cyan-800/80 pl-1.5 font-mono">
              {formatEps(currentEps)}
            </span>
          </div>
        );
      case 'CONNECTING':
        return (
          <div className="flex items-center gap-2 px-2.5 py-1 bg-amber-950/60 border border-amber-800/80 rounded font-mono text-xs">
            <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
            <span className="font-bold text-amber-300">CONNECTING...</span>
          </div>
        );
      case 'RECONNECTING':
        return (
          <div className="flex items-center gap-2 px-2.5 py-1 bg-orange-950/60 border border-orange-800/80 rounded font-mono text-xs">
            <span className="w-2 h-2 rounded-full bg-orange-400 animate-ping-slow" />
            <span className="font-bold text-orange-300">RECONNECTING</span>
          </div>
        );
      case 'OFFLINE':
      default:
        return (
          <div className="flex items-center gap-2 px-2.5 py-1 bg-red-950/60 border border-red-800/80 rounded font-mono text-xs">
            <span className="w-2 h-2 rounded-full bg-red-500" />
            <span className="font-bold text-red-300">OFFLINE</span>
          </div>
        );
    }
  };

  return (
    <header className="h-14 bg-[#090e18] border-b border-[#182235] px-4 flex items-center justify-between gap-4 sticky top-0 z-20 select-none">
      {/* Left side: Mobile Toggle + Global Search Trigger */}
      <div className="flex items-center gap-3 flex-1 max-w-xl">
        {/* Mobile menu trigger */}
        <button
          onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
          className="md:hidden text-slate-400 hover:text-slate-200 p-1.5 rounded hover:bg-[#16223b]"
        >
          <Menu className="w-5 h-5" />
        </button>

        {/* Global Security Search Trigger Button */}
        <button
          onClick={() => setGlobalSearchOpen(true)}
          className="flex items-center justify-between w-full max-w-md bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] hover:border-slate-600 rounded px-3 py-1.5 text-xs text-slate-400 transition-colors shadow-inner group"
        >
          <div className="flex items-center gap-2 truncate">
            <Search className="w-3.5 h-3.5 text-slate-400 group-hover:text-cyan-400 transition-colors" />
            <span className="truncate">
              Search IP, CVE, Host, Incident, Hash, or ask AI...
            </span>
          </div>
          <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono bg-[#182235] text-slate-300 rounded border border-[#23334d]">
            ⌘K
          </kbd>
        </button>
      </div>

      {/* Right side: Time Range, Mock Indicator, Telemetry WS Status, Notifications, User */}
      <div className="flex items-center gap-3">
        {/* Environment Badge */}
        {USE_MOCK_API ? (
          <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-amber-950/60 border border-amber-600/70 rounded text-[11px] font-mono font-bold text-amber-300 shadow-sm">
            <Radio className="w-3 h-3 text-amber-400" />
            DEMO MODE (SYNTHETIC DATA)
          </span>
        ) : (
          <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-0.5 bg-emerald-950/60 border border-emerald-500/50 rounded text-[11px] font-mono font-bold text-emerald-300 shadow-sm">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            API MODE
          </span>
        )}

        {/* Time Range Selector Dropdown */}
        <div className="hidden sm:flex items-center gap-1 bg-[#0c1220] border border-[#1e2d47] px-2 py-1 rounded text-xs text-slate-300">
          <Clock className="w-3.5 h-3.5 text-slate-400" />
          <select
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value as TimeRangeOption)}
            className="bg-transparent border-none text-xs font-mono focus:outline-none cursor-pointer text-slate-200"
          >
            <option value="15m" className="bg-[#0c1220] text-slate-200">Last 15 min</option>
            <option value="1h" className="bg-[#0c1220] text-slate-200">Last 1 hour</option>
            <option value="24h" className="bg-[#0c1220] text-slate-200">Last 24 hours</option>
            <option value="7d" className="bg-[#0c1220] text-slate-200">Last 7 days</option>
          </select>
        </div>

        {/* Live Engine / Indexer Health Pill */}
        {renderEngineIndexerBadge()}

        {/* Live WebSocket Status Pill */}
        {getWsStatusBadge()}

        {/* Internal SOC Chat Unread Badge */}
        <button
          onClick={() => navigate('/soc-chat')}
          className="relative text-slate-400 hover:text-cyan-300 p-2 rounded hover:bg-[#121b2f] transition-colors"
          title="Internal SOC Chat & Secure Sharing"
        >
          <MessageSquare className="w-4 h-4" />
          {chatUnreadCount > 0 && (
            <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-cyan-600 text-white text-[9px] font-bold flex items-center justify-center ring-2 ring-[#090e18]">
              {chatUnreadCount > 99 ? '99+' : chatUnreadCount}
            </span>
          )}
        </button>

        {/* Notification Bell */}
        <button
          onClick={toggleNotifications}
          className="relative text-slate-400 hover:text-slate-200 p-2 rounded hover:bg-[#121b2f] transition-colors"
          title="Security Notifications & Alerts"
        >
          <Bell className="w-4 h-4" />
          {unreadCount > 0 && (
            <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-red-500 ring-2 ring-[#090e18]" />
          )}
        </button>

        {/* User Profile & Role Switcher */}
        <div className="relative">
          <button
            onClick={() => setRoleDropdownOpen(!roleDropdownOpen)}
            className="flex items-center gap-2 p-1.5 rounded hover:bg-[#121b2f] transition-colors border border-transparent hover:border-[#1e2d47]"
          >
            <div className="w-7 h-7 rounded bg-gradient-to-tr from-cyan-600 to-indigo-600 flex items-center justify-center text-white text-xs font-mono font-bold">
              {user?.name ? user.name.slice(0, 2).toUpperCase() : 'SOC'}
            </div>
            <div className="hidden md:flex flex-col text-left leading-none">
              <span className="text-xs font-semibold text-slate-200 truncate max-w-[100px]">
                {user?.name}
              </span>
              <span className="text-[10px] font-mono text-cyan-400 mt-0.5">
                {user?.role}
              </span>
            </div>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </button>

          {/* Real User Profile Dropdown */}
          {roleDropdownOpen && (
            <div className="absolute right-0 mt-2 w-64 bg-[#0c121e] border border-[#1f2d47] rounded-lg shadow-2xl z-50 p-3 space-y-3 animate-in fade-in zoom-in-95 duration-100 font-mono">
              <div className="border-b border-[#182235] pb-2">
                <span className="text-[10px] text-slate-400 uppercase tracking-wider block">
                  AUTHENTICATED ANALYST
                </span>
                <span className="text-xs font-bold text-slate-100">{user?.name}</span>
                <span className="text-[11px] text-cyan-400 block truncate">{user?.email}</span>
                <span className="text-[10px] text-slate-500 block mt-1">
                  Department: {user?.department || 'SOC Operations'}
                </span>
                <div className="mt-1.5 flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded text-[10px] bg-cyan-950 text-cyan-300 border border-cyan-800">
                    {user?.role}
                  </span>
                  <span className="text-[10px] text-emerald-400 flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                    ACTIVE
                  </span>
                </div>
              </div>

              <button className="text-cyan-300 text-xs" onClick={()=>{setRoleDropdownOpen(false);navigate('/account')}}>Account security</button>
              {/* Logout */}
              <div>
                <button
                  onClick={async () => {
                    setRoleDropdownOpen(false);
                    await logout();
                  }}
                  className="w-full flex items-center gap-2 px-2 py-1.5 text-xs text-red-400 hover:bg-red-950/40 rounded transition-colors"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Terminate Session (Sign Out)</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
