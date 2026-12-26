import React from 'react';
import { NavLink } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import { useUIStore } from '../../store/uiStore';
import { Permission } from '../../types';
import { cn } from '../../utils/cn';
import {
  LayoutDashboard,
  Radio,
  ScrollText,
  ShieldAlert,
  Flame,
  Server,
  Bug,
  Globe2,
  FileCheck2,
  Share2,
  Search,
  Bot,
  Sparkles,
  Zap,
  BookOpen,
  Cog,
  FlaskConical,
  FileSpreadsheet,
  FileText,
  Users,
  Settings,
  ChevronLeft,
  ChevronRight,
  Shield,
  Compass,
  Database,
  Activity,
  MessageSquare,
} from 'lucide-react';

interface NavItemConfig {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  permission?: Permission;
  anyPermissions?: Permission[];
  badge?: string | number;
}

interface NavSection {
  title: string;
  items: NavItemConfig[];
}

export const Sidebar: React.FC = () => {
  const { user, hasPermission } = useAuthStore();
  const { sidebarCollapsed, toggleSidebar, mobileMenuOpen, setMobileMenuOpen } = useUIStore();

  const navSections: NavSection[] = [
    {
      title: 'SOC OPERATIONS',
      items: [
        { label: 'Security Posture', to: '/posture', icon: LayoutDashboard, permission: 'VIEW_ALERTS' },
        { label: 'AI Triage', to: '/triage', icon: Bot, permission: 'BASIC_AI_QUERY' },
        { label: 'AI Investigation', to: '/ai-analyst', icon: Sparkles, permission: 'BASIC_AI_QUERY' },
        { label: 'Search & Reporting', to: '/search', icon: Search, permission: 'SEARCH' },
        { label: 'Investigations', to: '/investigations', icon: Share2, permission: 'INVESTIGATE_INCIDENTS' },
        { label: 'SOC Chat & Sharing', to: '/soc-chat', icon: MessageSquare },
        { label: 'Incidents', to: '/incidents', icon: Flame, anyPermissions: ['INVESTIGATE_INCIDENTS', 'CREATE_INCIDENTS'] },
        { label: 'Threat Hunting', to: '/threat-hunting', icon: Compass, permission: 'THREAT_HUNTING' },
      ],
    },
    {
      title: 'DETECTION & INTEL',
      items: [
        { label: 'Security Intelligence', to: '/threat-intelligence', icon: Globe2, permission: 'THREAT_HUNTING' },
        { label: 'Detection Engineering', to: '/detection-engineering', icon: ShieldAlert, permission: 'VIEW_ALERTS' },
        { label: 'Assets & Vulnerabilities', to: '/assets-vulnerabilities', icon: Server, permission: 'VIEW_ALERTS' },
        { label: 'Evidence Intelligence', to: '/evidence', icon: FileCheck2, anyPermissions: ['VIEW_PROVENANCE', 'INVESTIGATE_INCIDENTS'] },
      ],
    },
    {
      title: 'INGESTION & FLEET',
      items: [
        { label: 'Data Sources', to: '/data-sources', icon: Database, permission: 'MANAGE_CONNECTORS' },
        { label: 'Forwarder Management', to: '/forwarders', icon: Radio, permission: 'MANAGE_FORWARDERS' },
      ],
    },
    {
      title: 'AUTOMATION & ADMIN',
      items: [
        { label: 'Automation and SOAR', to: '/soar', icon: Zap, anyPermissions: ['SOAR_EXECUTE_ACTION', 'EXECUTE_PLAYBOOKS'] },
        { label: 'Reports', to: '/reports', icon: FileText, permission: 'GENERATE_REPORTS' },
        { label: 'Audit Trail', to: '/audit', icon: ScrollText, permission: 'VIEW_AUDIT' },
        { label: 'Administration', to: '/admin', icon: Users, permission: 'MANAGE_USERS' },
        { label: 'Account security', to: '/account', icon: Shield },
        { label: 'System Health', to: '/system-health', icon: Activity },
      ],
    },
  ];

  return (
    <>
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 md:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}
      <aside
        onClick={(e) => {
          if (mobileMenuOpen && (e.target as HTMLElement).closest('a')) {
            setMobileMenuOpen(false);
          }
        }}
        className={cn(
          'bg-[#080d17] border-r border-[#182235] flex-col transition-all duration-200 select-none',
          mobileMenuOpen
            ? 'fixed inset-y-0 left-0 z-50 flex w-60 shadow-2xl h-screen'
            : cn('hidden md:flex z-30 sticky top-0 h-screen', sidebarCollapsed ? 'w-16' : 'w-60')
        )}
      >
      {/* Brand Header */}
      <div className="h-14 border-b border-[#182235] flex items-center justify-between px-3.5 bg-[#060a12]">
        <div className="flex items-center gap-2.5 overflow-hidden">
          {/* Subtle shark / security emblem */}
          <div className="p-1.5 bg-gradient-to-br from-cyan-500 to-indigo-600 rounded text-white shadow-sm flex-shrink-0">
            <Shield className="w-4 h-4 text-cyan-100" />
          </div>
          {!sidebarCollapsed && (
            <div className="flex flex-col leading-none">
              <span className="font-extrabold text-xs tracking-wider text-slate-100 font-mono">
                CYBERSHARK
              </span>
              <span className="text-[9px] font-mono tracking-widest text-cyan-400 font-bold mt-0.5">
                DEFENSE SOC
              </span>
            </div>
          )}
        </div>

        {/* Collapse button */}
        <button
          onClick={toggleSidebar}
          className="text-slate-400 hover:text-slate-200 p-1 rounded hover:bg-[#121b2f] transition-colors"
          title={sidebarCollapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
        >
          {sidebarCollapsed ? (
            <ChevronRight className="w-3.5 h-3.5" />
          ) : (
            <ChevronLeft className="w-3.5 h-3.5" />
          )}
        </button>
      </div>

      {/* Operational Tagline (only when expanded) */}
      {!sidebarCollapsed && (
        <div className="px-4 py-1.5 bg-[#0a0f1d] border-b border-[#182235]/60 text-[9px] font-mono tracking-widest text-slate-400 uppercase">
          AI-POWERED SECURITY OPERATIONS
        </div>
      )}

      {/* Navigation list */}
      <div className="flex-1 overflow-y-auto py-2 space-y-4 px-2 no-scrollbar">
        {navSections.map((sec) => {
          // Filter items by RBAC
          const visibleItems = sec.items.filter((item) => {
            if (item.to === '/triage' && !hasPermission('VIEW_ALERTS')) return false;
            if (item.to === '/search' && !hasPermission('VIEW_EVENTS')) return false;
            if (item.anyPermissions && item.anyPermissions.length > 0) {
              return item.anyPermissions.some((p) => hasPermission(p));
            }
            if (!item.permission) return true;
            return hasPermission(item.permission);
          });

          if (visibleItems.length === 0) return null;

          return (
            <div key={sec.title} className="space-y-0.5">
              {!sidebarCollapsed && (
                <div className="px-2.5 py-1 text-[10px] font-mono font-semibold text-slate-500 tracking-wider uppercase">
                  {sec.title}
                </div>
              )}
              {visibleItems.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 px-2.5 py-2 rounded text-xs font-medium transition-all group relative',
                        isActive
                          ? 'bg-cyan-500/15 text-cyan-300 font-semibold border-l-2 border-cyan-400 bg-gradient-to-r from-cyan-500/10 to-transparent'
                          : 'text-slate-400 hover:text-slate-200 hover:bg-[#121b2f] border-l-2 border-transparent'
                      )
                    }
                    title={sidebarCollapsed ? item.label : undefined}
                  >
                    <Icon className="w-4 h-4 flex-shrink-0 group-hover:text-cyan-400 transition-colors" />
                    {!sidebarCollapsed && (
                      <span className="truncate flex-1">{item.label}</span>
                    )}

                    {/* Badge */}
                    {!sidebarCollapsed && item.badge && (
                      <span
                        className={cn(
                          'text-[9px] font-mono font-bold px-1.5 py-0.2 rounded',
                          item.badge === 'LIVE'
                            ? 'bg-cyan-950 text-cyan-400 border border-cyan-800'
                            : item.badge === 'AI'
                              ? 'bg-indigo-950 text-indigo-300 border border-indigo-800'
                              : 'bg-[#182235] text-slate-300'
                        )}
                      >
                        {item.badge}
                      </span>
                    )}

                    {/* Tooltip for collapsed sidebar */}
                    {sidebarCollapsed && (
                      <div className="absolute left-full ml-2 px-2 py-1 bg-[#0c121e] border border-[#1f2d47] text-slate-200 text-xs rounded shadow-lg opacity-0 pointer-events-none group-hover:opacity-100 transition-opacity z-50 whitespace-nowrap">
                        {item.label}
                      </div>
                    )}
                  </NavLink>
                );
              })}
            </div>
          );
        })}
      </div>

      {/* User Info footer */}
      {user && (
        <div className="p-2.5 border-t border-[#182235] bg-[#060a12]">
          <div className="flex items-center gap-2">
            <div className="w-7 h-7 rounded bg-gradient-to-br from-indigo-500 to-cyan-500 flex items-center justify-center text-white text-xs font-mono font-bold flex-shrink-0">
              {user.name.slice(0, 2).toUpperCase()}
            </div>
            {!sidebarCollapsed && (
              <div className="flex flex-col min-w-0 flex-1">
                <span className="text-xs font-semibold text-slate-200 truncate">{user.name}</span>
                <span className="text-[10px] font-mono text-cyan-400 truncate">
                  {user.role.replace(/_/g, ' ')}
                </span>
              </div>
            )}
          </div>
        </div>
      )}
      </aside>
    </>
  );
};
