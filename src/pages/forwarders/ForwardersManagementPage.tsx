import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import {
  Radio,
  Plus,
  RefreshCw,
  Copy,
  Check,
  Terminal,
  KeyRound,
  Activity,
} from 'lucide-react';

interface ForwarderSummary {
  totalForwarders: number;
  authenticatedDevices: number;
  connectedDevices: number;
  telemetryActiveDevices: number;
  disconnectedDevices: number;
  unhealthyDevices: number;
  authFailedDevices: number;
  revokedDevices: number;
  averageBufferUtilization: number;
  historicalEventsDelivered: number;
  liveEps: number;
}

const STATUS_BADGE_STYLES: Record<string, string> = {
  TELEMETRY_ACTIVE: 'bg-emerald-950 text-emerald-300 border border-emerald-700',
  CONNECTED: 'bg-emerald-950 text-emerald-300 border border-emerald-800',
  ACTIVE: 'bg-emerald-950 text-emerald-300 border border-emerald-800',
  ENROLLED: 'bg-cyan-950 text-cyan-300 border border-cyan-800',
  CONNECTING: 'bg-sky-950 text-sky-300 border border-sky-800',
  PENDING_ENROLLMENT: 'bg-slate-900 text-slate-300 border border-slate-700',
  DISCONNECTED: 'bg-amber-950 text-amber-300 border border-amber-800',
  SUSPENDED: 'bg-yellow-950 text-yellow-300 border border-yellow-800',
  UNHEALTHY: 'bg-orange-950 text-orange-300 border border-orange-800',
  AUTHENTICATION_FAILED: 'bg-rose-950 text-rose-300 border border-rose-800',
  REVOKED: 'bg-red-950 text-red-300 border border-red-800',
};

export const ForwardersManagementPage: React.FC = () => {
  const [forwarders, setForwarders] = useState<any[]>([]);
  const [summary, setSummary] = useState<ForwarderSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [enrollData, setEnrollData] = useState<any>(null);
  const [copiedBash, setCopiedBash] = useState(false);
  const [copiedPs, setCopiedPs] = useState(false);
  const [copiedFw, setCopiedFw] = useState(false);
  const [targetScope, setTargetScope] = useState<'lan' | 'local'>('lan');
  const [selectedServerUrl, setSelectedServerUrl] = useState<string>('');
  const [showTroubleshooting, setShowTroubleshooting] = useState(false);

  const fetchForwarders = async () => {
    setLoading(true);
    try {
      const [listRes, summaryRes] = await Promise.all([
        apiClient.get('/forwarders'),
        apiClient.get('/forwarders/summary'),
      ]);
      setForwarders(Array.isArray(listRes.data) ? listRes.data : []);
      setSummary(summaryRes.data || null);
    } catch (e) {
      console.error('Failed to load forwarders:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchForwarders();
  }, []);

  const handleGenerateToken = async (scopeOverride?: 'lan' | 'local', serverUrlOverride?: string) => {
    const scopeToUse = scopeOverride ?? targetScope;
    const payload: Record<string, string> = { targetScope: scopeToUse };
    if (serverUrlOverride) {
      payload.serverUrl = serverUrlOverride;
    }
    try {
      const res = await apiClient.post('/forwarders/generate-token', payload);
      setEnrollData(res.data);
      setTargetScope((res.data?.targetScope === 'local' ? 'local' : 'lan'));
      setSelectedServerUrl(res.data?.serverUrl || '');
      setEnrollModalOpen(true);
    } catch (e) {
      setActionMsg('Failed to generate enrollment token');
    }
  };

  const handleRevoke = async (fwdId: string) => {
    if (!confirm(`Are you sure you want to permanently revoke forwarder credentials for ${fwdId}?`)) return;
    try {
      await apiClient.post(`/forwarders/${fwdId}/revoke`);
      setActionMsg(`Revoked forwarder ${fwdId} and invalidated its credentials.`);
      await fetchForwarders();
    } catch (e) {
      setActionMsg(`Failed to revoke forwarder ${fwdId}`);
    }
  };

  const handleRotateToken = async (fwdId: string) => {
    try {
      const res = await apiClient.post(`/forwarders/${fwdId}/rotate-token`);
      setActionMsg(`Rotated token for ${fwdId}. New secret prefix: ${String(res.data?.secretToken || '').slice(0, 14)}...`);
      await fetchForwarders();
    } catch (e) {
      setActionMsg(`Failed to rotate token for ${fwdId}`);
    }
  };

  const handleTestConnection = async (fwdId: string) => {
    try {
      const res = await apiClient.post(`/forwarders/${fwdId}/test-connection`);
      const st = res.data?.status || 'UNKNOWN';
      setActionMsg(`Connection check for ${fwdId}: ${st} (connected=${Boolean(res.data?.connected)})`);
      await fetchForwarders();
    } catch (e) {
      setActionMsg(`Connection check failed for ${fwdId}`);
    }
  };

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Radio className="w-5 h-5 text-cyan-400" />
              FORWARDER MANAGEMENT CENTER
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              FLEET TELEMETRY
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Monitor genuine enrolled endpoint forwarders, 8-state lifecycle health, buffer queues, and credential revocation.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchForwarders}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Fleet</span>
          </button>
          <button
            onClick={() => handleGenerateToken()}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-sm transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Generate Enrollment Token</span>
          </button>
        </div>
      </div>

      {actionMsg && (
        <div className="px-3 py-2 bg-[#0c1220] border border-cyan-800/70 rounded text-cyan-200 flex items-center justify-between">
          <span>{actionMsg}</span>
          <button onClick={() => setActionMsg(null)} className="text-slate-400 hover:text-white ml-4">✕</button>
        </div>
      )}

      {/* Fleet Overview Cards (Authoritative Backend Summary) */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">TOTAL FORWARDERS</span>
          <span className="text-2xl font-bold text-white mt-1 block">
            {summary?.totalForwarders ?? forwarders.length}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">CONNECTED DEVICES</span>
          <span className="text-2xl font-bold text-emerald-400 mt-1 block">
            {summary?.connectedDevices ?? 0}
          </span>
          <span className="text-[10px] text-slate-500 mt-0.5 block">
            Telemetry-Active: {summary?.telemetryActiveDevices ?? 0}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">AVG BUFFER UTILIZATION</span>
          <span className="text-2xl font-bold text-cyan-400 mt-1 block">
            {(summary?.averageBufferUtilization ?? 0).toFixed(1)}%
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">HISTORICAL EVENTS DELIVERED</span>
          <span className="text-2xl font-bold text-indigo-300 mt-1 block">
            {(summary?.historicalEventsDelivered ?? 0).toLocaleString()}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">LIVE EPS</span>
          <span className="text-2xl font-bold text-cyan-300 mt-1 block">
            {(summary?.liveEps ?? 0).toFixed(2)}
          </span>
        </div>
      </div>

      {/* Fleet Table */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="p-3 border-b border-[#182235] flex items-center justify-between">
          <span className="font-bold text-slate-100">REGISTERED ENDPOINT FORWARDERS</span>
          <span className="text-[10px] text-slate-400">
            Authenticated: {summary?.authenticatedDevices ?? 0} • Revoked: {summary?.revokedDevices ?? 0}
          </span>
        </div>

        <div className="overflow-x-auto">
          {forwarders.length === 0 ? (
            <div className="p-8 text-center text-slate-400">
              No endpoint forwarders are currently enrolled. Generate an enrollment token to register a genuine device.
            </div>
          ) : (
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2.5 px-3">Hostname & ID</th>
                  <th className="py-2.5 px-3">Operating System</th>
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Version</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Buffer Queue</th>
                  <th className="py-2.5 px-3">Historical Delivered</th>
                  <th className="py-2.5 px-3">Last Heartbeat</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {forwarders.map((f) => {
                  const statusStr = String(f.status || 'UNKNOWN').toUpperCase();
                  const isRevoked = statusStr === 'REVOKED';
                  const badgeStyle = STATUS_BADGE_STYLES[statusStr] || 'bg-slate-900 text-slate-300 border border-slate-700';
                  return (
                    <tr key={f.id} className="hover:bg-[#121b2f] transition-colors">
                      <td className="py-2.5 px-3">
                        <div className="font-bold text-slate-200">{f.hostname}</div>
                        <div className="text-[10px] text-cyan-400">{f.id}</div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{f.osType}</td>
                      <td className="py-2.5 px-3 text-slate-400">{f.ipAddress}</td>
                      <td className="py-2.5 px-3 text-slate-400">v{f.version}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${badgeStyle}`}>
                          {statusStr}
                        </span>
                        {f.lastError && (
                          <div
                            className={`text-[10px] mt-0.5 max-w-[240px] truncate ${
                              statusStr === 'TELEMETRY_ACTIVE' || statusStr === 'CONNECTED'
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                            title={f.lastError}
                          >
                            {f.lastError}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="text-cyan-400 font-bold">{(f.bufferUtilization ?? 0).toFixed(1)}%</span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-200 font-bold">
                        <div>{(f.eventsDelivered ?? 0).toLocaleString()}</div>
                        <div className="text-[10px] text-slate-500 font-normal">
                          {f.lastEventIndexedAt ? `Last: ${new Date(f.lastEventIndexedAt).toLocaleString()}` : 'No indexed events'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-400">
                        {f.lastHeartbeat ? new Date(f.lastHeartbeat).toLocaleString() : 'Never'}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        {!isRevoked ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={() => handleTestConnection(f.id)}
                              title="Verify connection health"
                              className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors inline-flex items-center gap-1"
                            >
                              <Activity className="w-3 h-3 text-cyan-400" />
                              <span>Test</span>
                            </button>
                            <button
                              onClick={() => handleRotateToken(f.id)}
                              title="Rotate secret token"
                              className="px-2 py-1 bg-[#121b2f] hover:bg-[#1a2742] border border-[#1e2d47] rounded text-slate-300 transition-colors inline-flex items-center gap-1"
                            >
                              <KeyRound className="w-3 h-3 text-amber-400" />
                              <span>Rotate</span>
                            </button>
                            <button
                              onClick={() => handleRevoke(f.id)}
                              className="px-2.5 py-1 bg-red-950/60 hover:bg-red-900 border border-red-800/80 rounded text-red-300 transition-colors"
                            >
                              Revoke
                            </button>
                          </div>
                        ) : (
                          <span
                            className="text-slate-500"
                            title={f.revokedAt ? `Revoked at ${f.revokedAt}` : 'Revoked'}
                          >
                            Revoked
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Enrollment Token Modal */}
      {enrollModalOpen && enrollData && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-2xl w-full p-4 space-y-3 font-mono text-xs shadow-2xl my-8">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="font-bold text-white flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                FORWARDER ENROLLMENT &amp; INSTALLER CENTER
              </span>
              <div className="flex items-center gap-2">
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                  enrollData.installerStatus === 'INSTALLER_AVAILABLE'
                    ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                    : 'bg-red-950 text-red-300 border border-red-800'
                }`}>
                  {enrollData.installerStatus || 'INSTALLER_UNAVAILABLE'}
                </span>
                <button onClick={() => setEnrollModalOpen(false)} className="text-slate-400 hover:text-white">✕</button>
              </div>
            </div>

            {/* Target Network Selector (Localhost vs LAN Multi-Laptop) */}
            <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[10px] text-slate-400 uppercase font-bold">
                  Target Endpoint Reachability
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => handleGenerateToken('lan')}
                    className={`px-2.5 py-1 rounded text-[10px] font-bold border transition-colors ${
                      targetScope === 'lan'
                        ? 'bg-cyan-950 text-cyan-300 border-cyan-700'
                        : 'bg-[#0c1220] text-slate-400 border-[#1e2d47] hover:text-slate-200'
                    }`}
                  >
                    LAN / Remote Laptop {enrollData.primaryLanIp ? `(${enrollData.primaryLanIp})` : ''}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleGenerateToken('local')}
                    className={`px-2.5 py-1 rounded text-[10px] font-bold border transition-colors ${
                      targetScope === 'local'
                        ? 'bg-cyan-950 text-cyan-300 border-cyan-700'
                        : 'bg-[#0c1220] text-slate-400 border-[#1e2d47] hover:text-slate-200'
                    }`}
                  >
                    This PC (127.0.0.1)
                  </button>
                </div>
              </div>

              {Array.isArray(enrollData.lanCandidates) && enrollData.lanCandidates.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-[10px]">
                  <span className="text-slate-500">Detected Interfaces:</span>
                  <select
                    value={selectedServerUrl}
                    onChange={(e) => handleGenerateToken('lan', e.target.value)}
                    className="bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-200 text-[10px]"
                  >
                    {enrollData.localServerUrl && (
                      <option value={enrollData.localServerUrl}>
                        Loopback — {enrollData.localServerUrl}
                      </option>
                    )}
                    {enrollData.lanCandidates.map((c: any) => {
                      const candUrl = `http://${c.ip}:${enrollData.backendPort || 8080}`;
                      return (
                        <option key={c.ip} value={candUrl}>
                          {c.interface} ({c.isPrimary ? 'Primary LAN' : c.isVirtual ? 'Virtual Adapter' : 'LAN'}) — {candUrl}
                        </option>
                      );
                    })}
                  </select>
                </div>
              )}

              {Array.isArray(enrollData.lanGuidance) && enrollData.lanGuidance.length > 0 && (
                <div className="text-[10px] text-amber-300/90 space-y-0.5">
                  {enrollData.lanGuidance.map((g: string, idx: number) => (
                    <div key={idx}>• {g}</div>
                  ))}
                </div>
              )}

              {targetScope === 'lan' && enrollData.firewallRuleCommand && (
                <div className="relative pt-1">
                  <span className="text-[10px] text-slate-500 block mb-1">
                    Run once in elevated PowerShell on Server PC to allow friend&apos;s laptop inbound TCP {enrollData.backendPort || 8080}:
                  </span>
                  <pre className="p-2 pr-8 bg-[#060a12] border border-[#182235] rounded text-cyan-200 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                    {enrollData.firewallRuleCommand}
                  </pre>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(enrollData.firewallRuleCommand || '');
                      setCopiedFw(true);
                      setTimeout(() => setCopiedFw(false), 2000);
                    }}
                    className="absolute right-2 bottom-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                  >
                    {copiedFw ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  </button>
                </div>
              )}
            </div>

            {/* Metadata Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 p-2.5 bg-[#070b14] border border-[#16223b] rounded text-[11px]">
              <div>
                <span className="text-[10px] text-slate-500 block">SERVER URL</span>
                <span className="text-slate-200 break-all">{enrollData.serverUrl || 'N/A'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">TARGET OS / ARCH</span>
                <span className="text-slate-200">Windows / Linux ({enrollData.architecture || 'x64'})</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">VERSION</span>
                <span className="text-cyan-300">v{enrollData.version || '2.0.0'}</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">TOKEN EXPIRY</span>
                <span className="text-slate-300">{enrollData.expiresAt ? new Date(enrollData.expiresAt).toLocaleString() : 'N/A'}</span>
              </div>
            </div>

            <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded space-y-1">
              <span className="text-[10px] text-slate-400 block uppercase">Single-Use Enrollment Token (Org-Bound):</span>
              <code className="text-cyan-300 font-bold text-sm block">{enrollData.enrollmentToken}</code>
              {enrollData.packageSha256 && (
                <span className="text-[10px] text-slate-500 block break-all">
                  Package SHA-256: {enrollData.packageSha256}
                </span>
              )}
            </div>

            {enrollData.installerStatus !== 'INSTALLER_AVAILABLE' ? (
              <div className="p-3 bg-red-950/40 border border-red-800 rounded text-red-200 space-y-1">
                <div className="font-bold">Installer Unavailable ({enrollData.installerStatus})</div>
                <ul className="list-disc pl-4 text-[11px]">
                  {(enrollData.diagnostics || ['Configured installer URL is unreachable or invalid.']).map((d: string, i: number) => (
                    <li key={i}>{d}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <>
                {/* Windows Installation */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-slate-400 uppercase font-bold">
                      Windows 10/11 / Server (Explicit Download + SHA-256 Verify + Enroll):
                    </span>
                    <a
                      href={enrollData.windowsInstallerUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[10px] text-cyan-400 hover:underline"
                    >
                      Download install.ps1
                    </a>
                  </div>
                  <div className="relative">
                    <pre className="p-2.5 pr-9 bg-[#060a12] border border-[#182235] rounded text-slate-300 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                      {enrollData.installCommandWindows}
                    </pre>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(enrollData.installCommandWindows || '');
                        setCopiedPs(true);
                        setTimeout(() => setCopiedPs(false), 2000);
                      }}
                      className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                    >
                      {copiedPs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                {/* Linux Installation */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-slate-400 uppercase font-bold">
                      Linux (Ubuntu / Debian / RHEL):
                    </span>
                    <a
                      href={enrollData.linuxInstallerUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[10px] text-cyan-400 hover:underline"
                    >
                      Download install.sh
                    </a>
                  </div>
                  <div className="relative">
                    <pre className="p-2.5 pr-9 bg-[#060a12] border border-[#182235] rounded text-slate-300 text-[10px] overflow-x-auto whitespace-pre-wrap break-all">
                      {enrollData.installCommandLinux}
                    </pre>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(enrollData.installCommandLinux || '');
                        setCopiedBash(true);
                        setTimeout(() => setCopiedBash(false), 2000);
                      }}
                      className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                    >
                      {copiedBash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded text-[11px] text-slate-300 space-y-1">
                  <div className="font-bold text-slate-200">Post-Install Verification Steps:</div>
                  <div>1. Confirm the script prints <code className="text-emerald-300">SHA-256 package integrity verified</code> and <code className="text-emerald-300">SUCCEEDED</code>.</div>
                  <div>2. Click <strong className="text-cyan-300">Refresh Fleet</strong> below and verify the device transitions to <code className="text-emerald-300">CONNECTED</code>.</div>
                  {enrollData.packageUrl && (
                    <div>
                      3. Direct package archive:{' '}
                      <a href={enrollData.packageUrl} target="_blank" rel="noreferrer" className="text-cyan-400 hover:underline">
                        cybershark-forwarder.zip
                      </a>
                    </div>
                  )}
                </div>
              </>
            )}

            {/* Troubleshooting Accordion */}
            <div className="border-t border-[#182235] pt-2">
              <button
                onClick={() => setShowTroubleshooting((v) => !v)}
                className="text-[11px] text-cyan-400 hover:underline font-bold"
              >
                {showTroubleshooting ? '▾ Hide Installation Troubleshooting Guide' : '▸ Show Installation Troubleshooting Guide (11 Checks)'}
              </button>
              {showTroubleshooting && (
                <div className="mt-2 p-2.5 bg-[#070b14] border border-[#16223b] rounded text-[10px] text-slate-300 space-y-1 max-h-44 overflow-y-auto">
                  <div><strong>DNS Resolution Failure:</strong> Verify <code>CYBERSHARK_PUBLIC_SERVER_URL</code> resolves via <code>Resolve-DnsName</code> / <code>nslookup</code>.</div>
                  <div><strong>Server Unreachable:</strong> Confirm firewall allows TCP 8000/443 from the endpoint to the CyberShark gateway.</div>
                  <div><strong>TLS Certificate Failure:</strong> Install your internal CA root certificate into the OS trust store; never bypass TLS in production.</div>
                  <div><strong>Expired / Invalid Token:</strong> Tokens are single-use and expire in 24h; generate a fresh token above.</div>
                  <div><strong>Insufficient Permissions:</strong> Run an elevated PowerShell / <code>sudo</code> shell to register system services.</div>
                  <div><strong>Package Verification Failure:</strong> Re-download <code>cybershark-forwarder.zip</code> and compare against <code>.sha256</code>.</div>
                  <div><strong>Service Install / Start Failure:</strong> Check Python 3.10+ is on system PATH and inspect <code>Get-ScheduledTask CyberSharkForwarder</code> / <code>journalctl -u cybershark-forwarder</code>.</div>
                  <div><strong>Heartbeat / No Telemetry:</strong> Ensure Windows Event Log permissions or Linux <code>/var/log</code> read permissions and check device status is not <code>REVOKED</code>.</div>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
              <button
                onClick={() => fetchForwarders()}
                className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#1a2742] text-slate-200 rounded border border-[#1e2d47]"
              >
                Verify Enrollment
              </button>
              <button
                onClick={() => setEnrollModalOpen(false)}
                className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
