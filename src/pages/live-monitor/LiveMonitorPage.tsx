import React, { useState, useMemo, useRef, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useLiveStreamStore } from '../../store/liveStreamStore';
import { socketService } from '../../services/websocket/socketService';
import { USE_MOCK_API } from '../../services/api/client';
import { eventsApi } from '../../services/api/events';
import { SecurityEvent, EventSource } from '../../types';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { StatusBadge } from '../../components/security/StatusBadge';
import { Button } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { Tabs } from '../../components/ui/Tabs';
import { formatTimeOnly, formatTimestamp } from '../../utils/formatters';
import {
  Radio,
  Play,
  Pause,
  ArrowDown,
  Search,
  Copy,
  Check,
  Code,
  FileText,
  Sliders,
  ExternalLink,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  Code2,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { cn } from '../../utils/cn';

function getEventField(evt: SecurityEvent, key: 'summary' | 'host' | 'srcIp' | 'dstIp' | 'user'): string {
  const anyEvt = evt as any;
  if (key === 'summary') return evt.eventType || anyEvt.rule || anyEvt.message || 'Security Event';
  if (key === 'host') return evt.host || anyEvt.agent_name || '—';
  if (key === 'srcIp') return evt.sourceIp || anyEvt.src_ip || '—';
  if (key === 'dstIp') return evt.destinationIp || anyEvt.dst_ip || '—';
  return evt.user || '—';
}

export const LiveMonitorPage: React.FC = () => {
  const {
    events,
    isPaused,
    togglePause,
    autoScroll,
    setAutoScroll,
    selectedEvent,
    drawerOpen,
    openEventDrawer,
    closeEventDrawer,
    clearEvents,
    wsStatus,
    currentEps,
  } = useLiveStreamStore();

  const { data: indexerProbe, refetch: refetchIndexer } = useQuery({
    queryKey: ['live-monitor-indexer-health'],
    queryFn: () => eventsApi.getLogsGet({ page: 1, limit: 1 }),
    refetchInterval: 15000,
  });

  const indexerConnected = indexerProbe?.indexer_connected !== false;
  const indexerError = indexerProbe?.indexer_error || null;

  const [searchQuery, setSearchQuery] = useState('');
  useEffect(() => {
    socketService.sendFilter(searchQuery);
  }, [searchQuery]);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [activeDrawerTab, setActiveDrawerTab] = useState<'normalized' | 'raw' | 'json'>('normalized');
  const [copiedId, setCopiedId] = useState(false);

  const streamContainerRef = useRef<HTMLDivElement>(null);

  // Auto-scroll effect
  useEffect(() => {
    if (autoScroll && streamContainerRef.current && !isPaused) {
      streamContainerRef.current.scrollTop = 0;
    }
  }, [events, autoScroll, isPaused]);

  // Filtered Events (null-safe on real telemetry fields)
  const filteredEvents = useMemo(() => {
    return events.filter((e) => {
      if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
      if (sourceFilter !== 'all' && e.source !== sourceFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const summary = getEventField(e, 'summary').toLowerCase();
        const hostVal = getEventField(e, 'host').toLowerCase();
        const userVal = getEventField(e, 'user').toLowerCase();
        const srcIp = getEventField(e, 'srcIp');
        const dstIp = getEventField(e, 'dstIp');
        return (
          summary.includes(q) ||
          hostVal.includes(q) ||
          userVal.includes(q) ||
          srcIp.includes(q) ||
          dstIp.includes(q) ||
          String(e.id || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [events, severityFilter, sourceFilter, searchQuery]);

  const sources: EventSource[] = [
    'Windows',
    'EDR',
    'Linux/Syslog',
    'Cloud',
    'Firewall/IDS',
    'Application',
  ];

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 1500);
  };

  return (
    <div className="space-y-4 flex flex-col h-[calc(100vh-6.5rem)]">
      {/* Header Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-3.5 rounded-lg shadow-sm">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded text-cyan-400">
            <Radio className="w-5 h-5 live-indicator" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                LIVE SIEM SECURITY TELEMETRY STREAM
              </h1>
              <span
                className={cn(
                  'text-[10px] font-mono px-2 py-0.5 rounded font-semibold',
                  wsStatus === 'LIVE'
                    ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                    : wsStatus === 'RECONNECTING'
                      ? 'bg-amber-950 text-amber-300 border border-amber-800'
                      : 'bg-red-950 text-red-300 border border-red-800'
                )}
              >
                {wsStatus} ({currentEps.toLocaleString()} EPS)
              </span>
              <span
                className={cn(
                  'text-[10px] font-mono px-2 py-0.5 rounded font-semibold',
                  indexerConnected
                    ? 'bg-cyan-950/70 text-cyan-300 border border-cyan-800/80'
                    : 'bg-amber-950 text-amber-300 border border-amber-700'
                )}
              >
                {indexerConnected ? 'INDEXER ONLINE' : 'INDEXER OFFLINE'}
              </span>
              {!USE_MOCK_API && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#080d17] border border-[#1f2d47] text-slate-400">
                  REAL STREAM ONLY
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              High-throughput live WebSocket ingestion pipe with normalized telemetry inspection and CSQL pivot.
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2">
          {wsStatus !== 'LIVE' && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => socketService.connect()}
              leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
            >
              Reconnect
            </Button>
          )}

          {/* Pause / Resume Button */}
          <Button
            variant={isPaused ? 'accent' : 'secondary'}
            size="sm"
            onClick={togglePause}
            leftIcon={isPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
          >
            {isPaused ? 'Resume Telemetry Stream' : 'Pause Stream'}
          </Button>

          {/* Auto-Scroll Toggle */}
          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={cn(
              'px-2.5 py-1.5 rounded text-xs font-mono border transition-colors flex items-center gap-1.5',
              autoScroll
                ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300 font-semibold'
                : 'bg-[#080d17] border-[#182235] text-slate-400 hover:text-slate-200'
            )}
            title="Lock stream to latest incoming event"
          >
            <ArrowDown className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Auto-Scroll</span>
          </button>

          <Button variant="ghost" size="xs" onClick={clearEvents} className="text-slate-400 hover:text-red-400">
            Clear Buffer
          </Button>
        </div>
      </div>

      {/* Diagnostic Banner when Indexer Offline */}
      {!indexerConnected && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-amber-950/60 border border-amber-700/80 text-amber-200 rounded-lg px-4 py-2 font-mono text-xs">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>CyberShark Indexer Offline:</strong>{' '}
              {indexerError || 'Indexer health probe failed; only live WebSocket frames are buffered.'}
            </span>
          </div>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => refetchIndexer()}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Retry Health Check
          </Button>
        </div>
      )}

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-2.5 rounded-lg font-mono text-xs">
        {/* Search */}
        <div className="flex items-center gap-2 flex-1 max-w-sm">
          <Search className="w-3.5 h-3.5 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search host, user, IP, rule..."
            className="w-full bg-transparent text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
          />
        </div>

        {/* Severity Filter Pills */}
        <div className="flex items-center gap-1.5">
          <span className="text-[11px] text-slate-400 font-sans">Severity:</span>
          {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={cn(
                'px-2 py-0.5 rounded text-[11px] capitalize transition-colors',
                severityFilter === sev
                  ? 'bg-cyan-600 text-white font-bold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {sev}
            </button>
          ))}
        </div>

        {/* Source Filter Dropdown */}
        <div className="flex items-center gap-1.5">
          <span className="text-[11px] text-slate-400 font-sans">Source:</span>
          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="bg-[#121b2f] border border-[#1f2d47] text-xs text-slate-200 px-2 py-1 rounded focus:outline-none cursor-pointer"
          >
            <option value="all">All Sources</option>
            {sources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
        </div>

        {/* Record count */}
        <span className="text-[11px] text-slate-500 font-sans">
          Showing <strong className="text-slate-300">{filteredEvents.length}</strong> buffered events
        </span>
      </div>

      {/* Real-time Virtualized/Dense Security Event Table */}
      <div
        ref={streamContainerRef}
        className="flex-1 bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-y-auto overflow-x-auto shadow-inner"
      >
        <table className="w-full text-left font-mono text-xs border-collapse">
          <thead className="bg-[#080d17] sticky top-0 z-10 border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
            <tr>
              <th className="py-2.5 px-3">Timestamp</th>
              <th className="py-2.5 px-3">Source</th>
              <th className="py-2.5 px-3">Event Type</th>
              <th className="py-2.5 px-3">Severity</th>
              <th className="py-2.5 px-3">Host</th>
              <th className="py-2.5 px-3">User</th>
              <th className="py-2.5 px-3">Source IP</th>
              <th className="py-2.5 px-3">Destination</th>
              <th className="py-2.5 px-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#182235]/60">
            {filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={9} className="py-12 px-4 text-center text-slate-400 font-mono text-xs">
                  0 events found — check connected forwarders ({wsStatus})
                </td>
              </tr>
            ) : filteredEvents.map((evt) => (
              <tr
                key={evt.id}
                onClick={() => openEventDrawer(evt)}
                className="soc-table-row cursor-pointer transition-colors"
              >
                <td className="py-2 px-3 text-slate-400 whitespace-nowrap text-[11px]">
                  {formatTimeOnly(evt.timestamp)}
                </td>
                <td className="py-2 px-3 whitespace-nowrap">
                  <span className="text-[10px] px-1.5 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded font-semibold">
                    {evt.source}
                  </span>
                </td>
                <td className="py-2 px-3 text-slate-200 font-sans font-medium max-w-[200px] truncate">
                  {getEventField(evt, 'summary')}
                </td>
                <td className="py-2 px-3 whitespace-nowrap">
                  <SeverityBadge severity={evt.severity} size="xs" />
                </td>
                <td className="py-2 px-3 text-cyan-300 whitespace-nowrap">{getEventField(evt, 'host')}</td>
                <td className="py-2 px-3 text-slate-300 whitespace-nowrap">{getEventField(evt, 'user')}</td>
                <td className="py-2 px-3 text-slate-300 whitespace-nowrap">{getEventField(evt, 'srcIp')}</td>
                <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                  {getEventField(evt, 'dstIp')}
                  {evt.destinationPort ? `:${evt.destinationPort}` : ''}
                </td>
                <td className="py-2 px-3 whitespace-nowrap">
                  <StatusBadge status={evt.status} size="xs" />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Event Detail Drawer */}
      <Drawer
        isOpen={drawerOpen}
        onClose={closeEventDrawer}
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
        subtitle={selectedEvent ? `Source: ${selectedEvent.source} • Host: ${selectedEvent.host}` : undefined}
        width="lg"
      >
        {selectedEvent && (
          <div className="space-y-4 font-mono text-xs">
            {/* Quick Actions & Copy */}
            <div className="flex items-center justify-between border-b border-[#182235] pb-3">
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => handleCopy(selectedEvent.id)}
                  leftIcon={copiedId ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                >
                  {copiedId ? 'Event ID Copied' : 'Copy Event ID'}
                </Button>
                <Link
                  to={`/search?q=${encodeURIComponent(`search host="${getEventField(selectedEvent, 'host')}" | head 50`)}`}
                  className="inline-flex items-center gap-1 px-2.5 py-1 bg-cyan-950/60 border border-cyan-800 rounded text-cyan-300 hover:bg-cyan-900/60 font-sans"
                >
                  <Code2 className="w-3.5 h-3.5" />
                  <span>Pivot to CSQL</span>
                </Link>
              </div>

              {selectedEvent.incidentId && (
                <Link
                  to={`/incidents/${selectedEvent.incidentId}`}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-red-950/60 border border-red-800/80 rounded text-red-300 hover:bg-red-900/60 transition-colors font-sans"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Linked Incident ({selectedEvent.incidentId})</span>
                </Link>
              )}
            </div>

            {/* Event Key Parameters Grid */}
            <div className="grid grid-cols-2 gap-2.5 bg-[#080d17] border border-[#182235] rounded p-3">
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Timestamp (UTC)</span>
                <span className="text-slate-200">{formatTimestamp(selectedEvent.timestamp)}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Source System</span>
                <span className="text-cyan-300 font-semibold">{selectedEvent.source}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Host Target</span>
                <span className="text-slate-200">{selectedEvent.host}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">User Identity</span>
                <span className="text-slate-200">{selectedEvent.user}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Source IP</span>
                <span className="text-slate-200">{selectedEvent.sourceIp}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-400 uppercase block">Destination</span>
                <span className="text-slate-200">
                  {selectedEvent.destinationIp}
                  {selectedEvent.destinationPort ? `:${selectedEvent.destinationPort}` : ''}
                </span>
              </div>
              {selectedEvent.evidenceId && (
                <div className="col-span-2 border-t border-[#182235] pt-2">
                  <span className="text-[10px] text-slate-400 uppercase block">Evidence Seal</span>
                  <Link
                    to={`/evidence/${selectedEvent.evidenceId}`}
                    className="text-cyan-400 hover:underline inline-flex items-center gap-1 font-semibold mt-0.5"
                  >
                    <span>{selectedEvent.evidenceId} (Inspect Trust Provenance)</span>
                    <ExternalLink className="w-3 h-3" />
                  </Link>
                </div>
              )}
            </div>

            {/* Tabs for Technical Views */}
            <div className="border-t border-[#182235] pt-3">
              <Tabs
                variant="pills"
                activeTab={activeDrawerTab}
                onChange={(id) => setActiveDrawerTab(id as never)}
                tabs={[
                  { id: 'normalized', label: 'Normalized Key-Value', icon: <Sliders className="w-3 h-3" /> },
                  { id: 'raw', label: 'Raw Log Stream', icon: <FileText className="w-3 h-3" /> },
                  { id: 'json', label: 'Technical JSON', icon: <Code className="w-3 h-3" /> },
                ]}
              />

              <div className="mt-3">
                {activeDrawerTab === 'normalized' && (
                  <div className="space-y-1.5 bg-[#080d17] border border-[#182235] rounded p-3 text-[11px]">
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">event.id:</span>
                      <span className="text-slate-200">{selectedEvent.id}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">event.category:</span>
                      <span className="text-slate-200">security.telemetry</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">source.ip:</span>
                      <span className="text-slate-200">{selectedEvent.sourceIp}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                      <span className="text-slate-400">destination.ip:</span>
                      <span className="text-slate-200">{selectedEvent.destinationIp}</span>
                    </div>
                    {selectedEvent.processName && (
                      <div className="flex justify-between border-b border-[#182235]/60 pb-1">
                        <span className="text-slate-400">process.name:</span>
                        <span className="text-cyan-300">{selectedEvent.processName}</span>
                      </div>
                    )}
                    {selectedEvent.hashSha256 && (
                      <div className="flex flex-col gap-0.5 pt-1">
                        <span className="text-slate-400">process.hash.sha256:</span>
                        <span className="text-indigo-300 break-all">{selectedEvent.hashSha256}</span>
                      </div>
                    )}
                  </div>
                )}

                {activeDrawerTab === 'raw' && (
                  <div className="bg-[#080d17] border border-[#182235] rounded p-3 text-[11px] text-slate-300 font-mono leading-relaxed whitespace-pre-wrap">
                    {selectedEvent.rawLog || `EVENT_ID=${selectedEvent.id} TIMESTAMP=${selectedEvent.timestamp} SRC=${selectedEvent.sourceIp} DST=${selectedEvent.destinationIp} PROTO=${selectedEvent.protocol || 'TCP'}`}
                  </div>
                )}

                {activeDrawerTab === 'json' && (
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
