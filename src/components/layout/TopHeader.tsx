import React, { useState, useEffect, useRef } from 'react';
import { useAuthStore } from '../../store/authStore';
import { useLiveStreamStore } from '../../store/liveStreamStore';
import { useNotificationStore } from '../../store/notificationStore';
import { useUIStore, TimeRangeOption } from '../../store/uiStore';
import { formatEps } from '../../utils/formatters';
import { USE_MOCK_API } from '../../services/api/client';
import {
  Search,
  Bell,
  Radio,
  Clock,
  LogOut,
  Shield,
  ChevronDown,
  KeyRound,
  ShieldCheck,
  UserCheck,
  Users,
  Menu,
} from 'lucide-react';
import { Link } from 'react-router-dom';

export const TopHeader: React.FC = () => {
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
  const roleDropdownRef = useRef<HTMLDivElement>(null);

  // Close identity popup when clicking anywhere outside
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (
        roleDropdownRef.current &&
        !roleDropdownRef.current.contains(event.target as Node)
      ) {
        setRoleDropdownOpen(false);
      }
    };

    if (roleDropdownOpen) {
      document.addEventListener('mousedown', handleClickOutside);
    }
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [roleDropdownOpen]);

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
          <span className="hidden lg:inline-flex items-center gap-1 px-2 py-0.5 bg-amber-950/40 border border-amber-800/60 rounded text-[10px] font-mono font-bold text-amber-300">
            <Radio className="w-2.5 h-2.5" />
            MOCK MODE
          </span>
        ) : (
          <span className="hidden lg:inline-flex items-center gap-1 px-2 py-0.5 bg-emerald-950/40 border border-emerald-800/60 rounded text-[10px] font-mono font-bold text-emerald-300">
            CONNECTED TO BACKEND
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

        {/* Live WebSocket Status Pill */}
        {getWsStatusBadge()}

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
        <div className="relative" ref={roleDropdownRef}>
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

          {/* Secure Authenticated Analyst Profile Dropdown */}
          {roleDropdownOpen && (
            <div className="absolute right-0 mt-2 w-72 bg-[#0c121e] border border-[#1f2d47] rounded-xl shadow-2xl z-50 p-3 space-y-3 animate-in fade-in zoom-in-95 duration-100">
              {/* Identity Header */}
              <div className="pb-2 border-b border-[#182235]">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-wider font-bold flex items-center gap-1">
                    <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                    AUTHENTICATED IDENTITY
                  </span>
                  <span className="text-[9px] font-mono px-1.5 py-0.2 bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 rounded">
                    JWT ACTIVE
                  </span>
                </div>
                <h4 className="text-xs font-bold text-slate-100 font-mono truncate">{user?.name}</h4>
                <p className="text-[11px] text-slate-400 font-mono truncate">{user?.email}</p>
                <p className="text-[10px] text-slate-500 font-mono mt-0.5">ID: {user?.id}</p>
              </div>

              {/* Security Clearance & Department */}
              <div className="bg-[#080d17] p-2 rounded-lg border border-[#182235] space-y-1.5 font-mono text-[11px]">
                <div className="flex items-center justify-between text-slate-300">
                  <span className="text-[10px] text-slate-400">Assigned Role:</span>
                  <span className="px-1.5 py-0.5 bg-[#121c2e] border border-[#20314f] text-cyan-300 font-semibold rounded text-[10px]">
                    {user?.role?.replace(/_/g, ' ')}
                  </span>
                </div>
                <div className="flex items-center justify-between text-slate-300">
                  <span className="text-[10px] text-slate-400">Department:</span>
                  <span className="text-slate-200 text-[10px] font-sans truncate max-w-[120px]">
                    {user?.department}
                  </span>
                </div>
                <div className="flex items-center justify-between text-slate-300">
                  <span className="text-[10px] text-slate-400">Clearance:</span>
                  <span className="text-emerald-400 text-[10px] font-bold">
                    {user?.role === 'SUPER_ADMIN' ? 'ROOT LEVEL 5' : user?.role === 'L3_ANALYST' ? 'TIER 3 ADVANCED' : 'TIER 1/2 STANDARD'}
                  </span>
                </div>
              </div>

              {/* Admin Quick Action */}
              {user?.role === 'SUPER_ADMIN' && (
                <div>
                  <Link
                    to="/users"
                    onClick={() => setRoleDropdownOpen(false)}
                    className="flex items-center justify-between w-full px-2.5 py-2 bg-cyan-950/40 hover:bg-cyan-900/40 border border-cyan-800/60 rounded-lg text-xs font-mono text-cyan-300 transition-colors"
                  >
                    <span className="flex items-center gap-1.5">
                      <Users className="w-3.5 h-3.5 text-cyan-400" />
                      User & RBAC Console
                    </span>
                    <span className="text-[10px] text-cyan-400/80">Manage</span>
                  </Link>
                </div>
              )}

              {/* Logout Button */}
              <div className="border-t border-[#182235] pt-1">
                <button
                  onClick={async () => {
                    setRoleDropdownOpen(false);
                    await logout();
                  }}
                  className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-mono text-red-400 hover:bg-red-950/40 border border-transparent hover:border-red-900/60 rounded-lg transition-colors font-semibold"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign Out Session</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
