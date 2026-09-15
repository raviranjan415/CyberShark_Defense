import React from 'react';
import { NavLink } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import { useUIStore } from '../../store/uiStore';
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
} from 'lucide-react';

interface NavItemConfig {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  permission?: string;
  badge?: string | number;
}

interface NavSection {
  title: string;
  items: NavItemConfig[];
}

export const Sidebar: React.FC = () => {
  const { user, hasPermission } = useAuthStore();
  const { sidebarCollapsed, toggleSidebar } = useUIStore();

  const navSections: NavSection[] = [
    {
      title: 'SOC',
      items: [
        { label: 'Dashboard', to: '/dashboard', icon: LayoutDashboard },
        { label: 'Live Monitor', to: '/live-monitor', icon: Radio, badge: 'LIVE' },
        { label: 'Logs Explorer', to: '/logs', icon: ScrollText, permission: 'VIEW_LOGS' },
        { label: 'Detections', to: '/detections', icon: ShieldAlert, permission: 'VIEW_ALERTS' },
        { label: 'Incidents', to: '/incidents', icon: Flame, badge: 8, permission: 'INVESTIGATE_INCIDENTS' },
      ],
    },
    {
      title: 'SECURITY',
      items: [
        { label: 'Assets', to: '/assets', icon: Server, badge: 247 },
        { label: 'Vulnerabilities', to: '/vulnerabilities', icon: Bug, badge: '4 Crit' },
        { label: 'Threat Intel', to: '/threat-intelligence', icon: Globe2, permission: 'THREAT_HUNTING' },
      ],
    },
    {
      title: 'INTELLIGENCE',
      items: [
        { label: 'Evidence', to: '/evidence', icon: FileCheck2 },
        { label: 'Evidence Graph', to: '/evidence-graph', icon: Share2 },
        { label: 'AI Search', to: '/ai-search', icon: Search, permission: 'BASIC_AI_QUERY' },
        { label: 'AI SOC Analyst', to: '/ai-analyst', icon: Bot, permission: 'BASIC_AI_QUERY', badge: 'AI' },
      ],
    },
    {
      title: 'RESPONSE',
      items: [
        { label: 'AI-SOAR', to: '/ai-soar', icon: Zap, badge: '1 Action' },
        { label: 'Playbooks', to: '/playbooks', icon: BookOpen },
        { label: 'Automation', to: '/automation', icon: Cog },
      ],
    },
    {
      title: 'GOVERNANCE',
      items: [
        { label: 'Policy Lab', to: '/policy-lab', icon: FlaskConical },
        { label: 'Audit & Provenance', to: '/audit', icon: FileSpreadsheet, permission: 'VIEW_AUDIT' },
        { label: 'Reports', to: '/reports', icon: FileText, permission: 'GENERATE_REPORTS' },
        { label: 'Users & Roles', to: '/users', icon: Users, permission: 'MANAGE_USERS' },
        { label: 'Settings', to: '/settings', icon: Settings },
      ],
    },
  ];

  return (
    <aside
      className={cn(
        'bg-[#080d17] border-r border-[#182235] flex flex-col transition-all duration-200 z-30 select-none sticky top-0 h-screen',
        sidebarCollapsed ? 'w-16' : 'w-60'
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
            if (!item.permission) return true;
            return hasPermission(item.permission as never);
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
  );
};
