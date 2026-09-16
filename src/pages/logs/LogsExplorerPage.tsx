import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { eventsApi } from '../../services/api/events';
import { SecurityEvent, Severity } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { Tabs } from '../../components/ui/Tabs';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { formatTimeOnly, formatTimestamp } from '../../utils/formatters';
import {
  ScrollText,
  Search,
  SlidersHorizontal,
  ChevronLeft,
  ChevronRight,
  Copy,
  Check,
  Code,
  FileText,
  Sliders,
  ExternalLink,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { cn } from '../../utils/cn';

export const LogsExplorerPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialSeverity = searchParams.get('severity') || 'all';

  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<string>(initialSeverity);
  const [source, setSource] = useState<string>('all');
  const [host, setHost] = useState<string>('');
  const [page, setPage] = useState(1);
  const limit = 20;

  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<'normalized' | 'raw' | 'json'>('normalized');
  const [copied, setCopied] = useState(false);

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['logs-explorer', query, severity, source, host, page],
    queryFn: () =>
      eventsApi.getEvents({
        query: query.trim() || undefined,
        severity: severity !== 'all' ? severity : undefined,
        source: source !== 'all' ? source : undefined,
        host: host.trim() || undefined,
        page,
        limit,
      }),
  });

  const totalPages = Math.ceil((data?.total || 0) / limit) || 1;

  const handleCopy = (id: string) => {
    navigator.clipboard.writeText(id);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="space-y-4 flex flex-col h-[calc(100vh-6.5rem)]">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-3.5 rounded-lg">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <ScrollText className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              HISTORICAL LOGS & TELEMETRY EXPLORER
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Structured multi-index query search across raw audit logs, EDR telemetry, and network flows.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
          <span>Results: <strong className="text-cyan-300">{data?.total || 0}</strong> events</span>
        </div>
      </div>

      {/* Query Filter Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 bg-[#080d17] border border-[#182235] p-3 rounded-lg font-mono text-xs">
        {/* Keyword Search */}
        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(1);
            }}
            placeholder="Search payload or user..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>

        {/* Severity */}
        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <span className="text-slate-500">Severity:</span>
          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            className="bg-transparent border-none text-xs text-slate-200 focus:outline-none cursor-pointer w-full"
          >
            <option value="all" className="bg-[#0c1220]">All Severities</option>
            <option value="critical" className="bg-[#0c1220]">Critical</option>
            <option value="high" className="bg-[#0c1220]">High</option>
            <option value="medium" className="bg-[#0c1220]">Medium</option>
            <option value="low" className="bg-[#0c1220]">Low</option>
            <option value="info" className="bg-[#0c1220]">Info</option>
          </select>
        </div>

        {/* Source */}
        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <span className="text-slate-500">Source:</span>
          <select
            value={source}
            onChange={(e) => {
              setSource(e.target.value);
              setPage(1);
            }}
            className="bg-transparent border-none text-xs text-slate-200 focus:outline-none cursor-pointer w-full"
          >
            <option value="all" className="bg-[#0c1220]">All Telemetry Sources</option>
            <option value="Windows" className="bg-[#0c1220]">Windows WEF</option>
            <option value="EDR" className="bg-[#0c1220]">EDR Sensor</option>
            <option value="Linux/Syslog" className="bg-[#0c1220]">Linux Syslog</option>
            <option value="Firewall/IDS" className="bg-[#0c1220]">Firewall / IDS</option>
            <option value="Cloud" className="bg-[#0c1220]">AWS / Cloud</option>
          </select>
        </div>

        {/* Host Filter */}
        <div className="flex items-center gap-2 bg-[#0c1220] border border-[#1f2d47] px-2.5 py-1.5 rounded">
          <span className="text-slate-500">Host:</span>
          <input
            value={host}
            onChange={(e) => {
              setHost(e.target.value);
              setPage(1);
            }}
            placeholder="e.g. WEB-SRV-01"
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>
      </div>

      {/* Main Table */}
      <div className="flex-1 bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-y-auto overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Executing structured log query..." />
        ) : !data || data.events.length === 0 ? (
          <EmptyState
            title="No Matching Logs Found"
            description="Adjust your search keywords or widen your severity / source filters."
          />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] sticky top-0 z-10 border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Event ID</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Host Target</th>
                <th className="py-2.5 px-3">User</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {data.events.map((evt) => (
                <tr
                  key={evt.id}
                  onClick={() => {
                    setSelectedEvent(evt);
                    setDrawerOpen(true);
                  }}
                  className="soc-table-row cursor-pointer transition-colors"
                >
                  <td className="py-2 px-3 text-slate-400 whitespace-nowrap text-[11px]">
                    {formatTimeOnly(evt.timestamp)}
                  </td>
                  <td className="py-2 px-3 text-cyan-400 font-semibold whitespace-nowrap">
                    {evt.id}
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                      {evt.source}
                    </span>
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <SeverityBadge severity={evt.severity} size="xs" />
                  </td>
                  <td className="py-2 px-3 text-slate-200 whitespace-nowrap">{evt.host}</td>
                  <td className="py-2 px-3 text-slate-300 whitespace-nowrap">{evt.user}</td>
                  <td className="py-2 px-3 text-slate-300 font-sans max-w-[240px] truncate">
                    {evt.eventType}
                  </td>
                  <td className="py-2 px-3 text-slate-400 whitespace-nowrap">{evt.sourceIp}</td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <StatusBadge status={evt.status} size="xs" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination Footer */}
      <div className="flex items-center justify-between px-3 py-2 bg-[#080d17] border border-[#182235] rounded-lg font-mono text-xs text-slate-400">
        <div>
          Page <strong className="text-slate-200">{page}</strong> of <strong className="text-slate-200">{totalPages}</strong>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            disabled={page === 1}
            leftIcon={<ChevronLeft className="w-3.5 h-3.5" />}
          >
            Previous
          </Button>

          <Button
            variant="secondary"
            size="xs"
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            disabled={page >= totalPages}
            rightIcon={<ChevronRight className="w-3.5 h-3.5" />}
          >
            Next
          </Button>
        </div>
      </div>

      {/* Log Detail Drawer */}
      <Drawer
        isOpen={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title={
          selectedEvent && (
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono font-bold text-cyan-400">{selectedEvent.id}</span>
              <SeverityBadge severity={selectedEvent.severity} size="xs" />
              <span className="text-xs text-slate-300 font-sans font-medium">
                {selectedEvent.eventType}
              </span>
            </div>
          )
        }
        subtitle={selectedEvent ? `Source: ${selectedEvent.source} • Target: ${selectedEvent.host}` : undefined}
        width="lg"
      >
        {selectedEvent && (
          <div className="space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#182235] pb-3">
              <Button
                variant="secondary"
                size="xs"
                onClick={() => handleCopy(selectedEvent.id)}
                leftIcon={copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
              >
                {copied ? 'Event ID Copied' : 'Copy Event ID'}
              </Button>

              {selectedEvent.incidentId && (
                <Link
                  to={`/incidents/${selectedEvent.incidentId}`}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-red-950/60 border border-red-800/80 rounded text-red-300 hover:bg-red-900/60 font-sans"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Linked Incident ({selectedEvent.incidentId})</span>
                </Link>
              )}
            </div>

            <div className="grid grid-cols-2 gap-2.5 bg-[#080d17] border border-[#182235] rounded p-3">
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Timestamp</span>
                <span className="text-slate-200">{formatTimestamp(selectedEvent.timestamp)}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Source Stream</span>
                <span className="text-cyan-300 font-semibold">{selectedEvent.source}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Host</span>
                <span className="text-slate-200">{selectedEvent.host}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">User</span>
                <span className="text-slate-200">{selectedEvent.user}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Source IP</span>
                <span className="text-slate-200">{selectedEvent.sourceIp}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Destination</span>
                <span className="text-slate-200">
                  {selectedEvent.destinationIp}:{selectedEvent.destinationPort || 80}
                </span>
              </div>
            </div>

            <div className="border-t border-[#182235] pt-3">
              <Tabs
                variant="pills"
                activeTab={activeTab}
                onChange={(id) => setActiveTab(id as never)}
                tabs={[
                  { id: 'normalized', label: 'Normalized View', icon: <Sliders className="w-3 h-3" /> },
                  { id: 'raw', label: 'Raw Log', icon: <FileText className="w-3 h-3" /> },
                  { id: 'json', label: 'JSON Payload', icon: <Code className="w-3 h-3" /> },
                ]}
              />

              <div className="mt-3">
                {activeTab === 'normalized' && (
                  <div className="space-y-1.5 bg-[#080d17] border border-[#182235] rounded p-3 text-[11px]">
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">event.id:</span>
                      <span className="text-slate-200">{selectedEvent.id}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">source.ip:</span>
                      <span className="text-slate-200">{selectedEvent.sourceIp}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">destination.ip:</span>
                      <span className="text-slate-200">{selectedEvent.destinationIp}</span>
                    </div>
                  </div>
                )}

                {activeTab === 'raw' && (
                  <div className="bg-[#080d17] border border-[#182235] rounded p-3 text-[11px] text-slate-300 font-mono whitespace-pre-wrap">
                    {selectedEvent.rawLog || `LOG_ENTRY=${selectedEvent.id} TIME=${selectedEvent.timestamp}`}
                  </div>
                )}

                {activeTab === 'json' && (
                  <pre className="bg-[#080d17] border border-[#182235] rounded p-3 text-[11px] text-cyan-300 font-mono overflow-x-auto">
                    {JSON.stringify(selectedEvent, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
};
