import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import {
  Radio,
  Plus,
  RefreshCw,
  Copy,
  Check,
  ShieldAlert,
  Server,
  Activity,
  AlertTriangle,
  Clock,
  Terminal,
} from 'lucide-react';

export const ForwardersManagementPage: React.FC = () => {
  const [forwarders, setForwarders] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [enrollData, setEnrollData] = useState<any>(null);
  const [copiedBash, setCopiedBash] = useState(false);
  const [copiedPs, setCopiedPs] = useState(false);

  const fetchForwarders = async () => {
    setLoading(true);
    try {
      const res = await apiClient.get('/forwarders');
      setForwarders(res.data);
    } catch (e) {
      console.error('Failed to load forwarders:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchForwarders();
  }, []);

  const handleGenerateToken = async () => {
    try {
      const res = await apiClient.post('/forwarders/generate-token');
      setEnrollData(res.data);
      setEnrollModalOpen(true);
    } catch (e) {
      alert('Failed to generate enrollment token');
    }
  };

  const handleRevoke = async (fwdId: string) => {
    if (!confirm(`Are you sure you want to revoke forwarder credentials for ${fwdId}?`)) return;
    try {
      await apiClient.post(`/forwarders/${fwdId}/revoke`);
      fetchForwarders();
      alert('Forwarder credentials revoked');
    } catch (e) {
      alert('Failed to revoke forwarder');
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
            Monitor real endpoint forwarders, buffer queues, disk retention checkpoints, and secure token rotation.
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
            onClick={handleGenerateToken}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-sm transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Generate Enrollment Token</span>
          </button>
        </div>
      </div>

      {/* Fleet Overview Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">TOTAL FORWARDERS</span>
          <span className="text-2xl font-bold text-white mt-1 block">{forwarders.length}</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">ACTIVE TELEMETRY HEARTS</span>
          <span className="text-2xl font-bold text-emerald-400 mt-1 block">
            {forwarders.filter((f) => f.status === 'ACTIVE').length}
          </span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">AVG BUFFER UTILIZATION</span>
          <span className="text-2xl font-bold text-cyan-400 mt-1 block">1.8%</span>
        </div>
        <div className="bg-[#0c1220] border border-[#1e2d47] p-3 rounded-lg">
          <span className="text-[10px] text-slate-500 block">EVENTS DELIVERED</span>
          <span className="text-2xl font-bold text-indigo-300 mt-1 block">
            {forwarders.reduce((acc, f) => acc + (f.eventsDelivered || 0), 0).toLocaleString()}
          </span>
        </div>
      </div>

      {/* Fleet Table */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="p-3 border-b border-[#182235] flex items-center justify-between">
          <span className="font-bold text-slate-100">REGISTERED ENDPOINT FORWARDERS</span>
          <span className="text-[10px] text-slate-400">Authenticated mutual TLS stream</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
              <tr>
                <th className="py-2.5 px-3">Hostname & ID</th>
                <th className="py-2.5 px-3">Operating System</th>
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Version</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Buffer Queue</th>
                <th className="py-2.5 px-3">Events Delivered</th>
                <th className="py-2.5 px-3">Last Heartbeat</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]">
              {forwarders.map((f) => (
                <tr key={f.id} className="hover:bg-[#121b2f] transition-colors">
                  <td className="py-2.5 px-3">
                    <div className="font-bold text-slate-200">{f.hostname}</div>
                    <div className="text-[10px] text-cyan-400">{f.id}</div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{f.osType}</td>
                  <td className="py-2.5 px-3 text-slate-400">{f.ipAddress}</td>
                  <td className="py-2.5 px-3 text-slate-400">v{f.version}</td>
                  <td className="py-2.5 px-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      f.status === 'ACTIVE'
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-red-950 text-red-300 border border-red-800'
                    }`}>
                      {f.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="text-cyan-400 font-bold">{f.bufferUtilization || 0.0}%</span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-200 font-bold">{f.eventsDelivered?.toLocaleString()}</td>
                  <td className="py-2.5 px-3 text-slate-400">{f.lastHeartbeat || 'Just now'}</td>
                  <td className="py-2.5 px-3 text-right">
                    {f.status === 'ACTIVE' ? (
                      <button
                        onClick={() => handleRevoke(f.id)}
                        className="px-2.5 py-1 bg-red-950/60 hover:bg-red-900 border border-red-800/80 rounded text-red-300 transition-colors"
                      >
                        Revoke
                      </button>
                    ) : (
                      <span className="text-slate-500">Revoked</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Enrollment Token Modal */}
      {enrollModalOpen && enrollData && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-xl w-full p-4 space-y-3 font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2">
              <span className="font-bold text-white flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                FORWARDER ENROLLMENT CREDENTIALS
              </span>
              <button onClick={() => setEnrollModalOpen(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <div className="p-2.5 bg-[#070b14] border border-[#16223b] rounded space-y-1">
              <span className="text-[10px] text-slate-400 block uppercase">Single-Use Enrollment Token:</span>
              <code className="text-cyan-300 font-bold text-sm block">{enrollData.enrollmentToken}</code>
              <span className="text-[10px] text-slate-500 block">Expires: {enrollData.expiresAt}</span>
            </div>

            {/* Linux Installation */}
            <div className="space-y-1">
              <span className="text-[10px] text-slate-400 block uppercase font-bold">Linux (Ubuntu / RHEL / Debian):</span>
              <div className="relative">
                <pre className="p-2.5 bg-[#060a12] border border-[#182235] rounded text-slate-300 text-[10px] overflow-x-auto">
                  {enrollData.installCommandLinux}
                </pre>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(enrollData.installCommandLinux);
                    setCopiedBash(true);
                    setTimeout(() => setCopiedBash(false), 2000);
                  }}
                  className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                >
                  {copiedBash ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* Windows Installation */}
            <div className="space-y-1">
              <span className="text-[10px] text-slate-400 block uppercase font-bold">Windows (PowerShell Admin):</span>
              <div className="relative">
                <pre className="p-2.5 bg-[#060a12] border border-[#182235] rounded text-slate-300 text-[10px] overflow-x-auto">
                  {enrollData.installCommandWindows}
                </pre>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(enrollData.installCommandWindows);
                    setCopiedPs(true);
                    setTimeout(() => setCopiedPs(false), 2000);
                  }}
                  className="absolute right-2 top-2 p-1 bg-[#121b2f] hover:bg-[#1a2742] rounded text-slate-300 border border-[#1e2d47]"
                >
                  {copiedPs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div className="flex justify-end pt-2 border-t border-[#182235]">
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
