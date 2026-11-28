import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import {
  Share2,
  Plus,
  Clock,
  User,
  AlertCircle,
  FileCheck2,
  Flame,
  Download,
  Send,
  MessageSquare,
  Shield,
  Layers,
  ChevronRight,
  ExternalLink,
} from 'lucide-react';

export const InvestigationsPage: React.FC = () => {
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [activeInv, setActiveInv] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [newNote, setNewNote] = useState('');
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newPriority, setNewPriority] = useState('HIGH');

  const fetchInvestigations = async () => {
    setLoading(true);
    try {
      const res = await apiClient.get('/investigations');
      setInvestigations(res.data);
      if (res.data.length > 0 && !activeInv) {
        loadInvestigationDetails(res.data[0].id);
      }
    } catch (e) {
      console.error('Failed to load investigations:', e);
    } finally {
      setLoading(false);
    }
  };

  const loadInvestigationDetails = async (id: string) => {
    try {
      const res = await apiClient.get(`/investigations/${id}`);
      setActiveInv(res.data);
    } catch (e) {
      console.error('Failed to load investigation details:', e);
    }
  };

  useEffect(() => {
    fetchInvestigations();
  }, []);

  const handleCreate = async () => {
    if (!newTitle) return;
    try {
      const res = await apiClient.post('/investigations', {
        title: newTitle,
        priority: newPriority,
        incidentIds: ['INC-2026-0881'],
      });
      setCreateModalOpen(false);
      setNewTitle('');
      fetchInvestigations();
      loadInvestigationDetails(res.data.id);
    } catch (e) {
      alert('Failed to create investigation workspace');
    }
  };

  const handleAddNote = async () => {
    if (!newNote || !activeInv) return;
    try {
      await apiClient.post(`/investigations/${activeInv.id}/notes`, { note: newNote });
      setNewNote('');
      loadInvestigationDetails(activeInv.id);
    } catch (e) {
      alert('Failed to append analyst note');
    }
  };

  const handleExportPackage = () => {
    if (!activeInv) return;
    window.open(`/api/v1/investigations/${activeInv.id}/export-package`, '_blank');
  };

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Share2 className="w-5 h-5 text-cyan-400" />
              INVESTIGATIONS WORKSPACE
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              SOC COLLABORATION
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Unified incident triage, entity relationship graph, chronological evidence timeline, and cryptographic dossier export.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setCreateModalOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Investigation</span>
          </button>
        </div>
      </div>

      {/* Main Workspace Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Investigation Workspaces List */}
        <div className="lg:col-span-4 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between border-b border-[#182235] pb-2 text-xs">
            <span className="font-bold text-slate-300">ACTIVE WORKSPACES</span>
            <span className="text-[10px] text-slate-500">{investigations.length} cases</span>
          </div>

          <div className="space-y-1.5 max-h-[75vh] overflow-y-auto no-scrollbar">
            {investigations.map((inv) => (
              <div
                key={inv.id}
                onClick={() => loadInvestigationDetails(inv.id)}
                className={`p-2.5 rounded border cursor-pointer transition-all ${
                  activeInv?.id === inv.id
                    ? 'bg-[#121b2f] border-cyan-600/80 shadow-sm'
                    : 'bg-[#070b14] border-[#16223b] hover:bg-[#0e1626]'
                }`}
              >
                <div className="flex items-center justify-between text-[11px] mb-1">
                  <span className="font-bold text-cyan-300">{inv.id}</span>
                  <span className={`px-1.5 py-0.2 rounded text-[9px] uppercase font-bold ${
                    inv.priority === 'HIGH' || inv.priority === 'CRITICAL'
                      ? 'bg-red-950 text-red-300 border border-red-800'
                      : 'bg-amber-950 text-amber-300 border border-amber-800'
                  }`}>
                    {inv.priority}
                  </span>
                </div>
                <div className="text-xs text-slate-200 font-semibold truncate">{inv.title}</div>
                <div className="flex items-center justify-between text-[10px] text-slate-500 mt-2">
                  <span>Analyst: {inv.assignedAnalyst}</span>
                  <span className="text-cyan-400">{inv.status}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right: Selected Investigation Deep Workspace */}
        {activeInv ? (
          <div className="lg:col-span-8 space-y-3">
            {/* Header Card */}
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3.5 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#182235] pb-2.5">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-cyan-400">{activeInv.id}</span>
                    <span className="px-2 py-0.2 rounded text-[10px] bg-red-950 text-red-300 border border-red-800 font-bold uppercase">
                      {activeInv.priority}
                    </span>
                    <span className="text-xs text-emerald-400 font-bold">{activeInv.status}</span>
                  </div>
                  <h2 className="text-sm font-bold text-white mt-1">{activeInv.title}</h2>
                </div>

                <button
                  onClick={handleExportPackage}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-[#121b2f] hover:bg-cyan-950 hover:text-cyan-300 border border-[#1e2d47] rounded text-xs text-slate-200 transition-colors"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Export Forensic Package</span>
                </button>
              </div>

              {/* Entity Relationship Graph Visualization */}
              <div className="bg-[#070b14] border border-[#16223b] rounded p-3 space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span className="font-bold flex items-center gap-1.5 text-cyan-300">
                    <Layers className="w-3.5 h-3.5" />
                    CORRELATED ENTITY GRAPH
                  </span>
                  <span className="text-[10px]">Real-time topology & kill-chain linkages</span>
                </div>

                <div className="p-3 bg-[#050811] rounded border border-[#121b2f] grid grid-cols-2 sm:grid-cols-4 gap-2 text-center text-xs">
                  <div className="p-2 bg-[#0c1220] border border-cyan-800/60 rounded">
                    <span className="text-[9px] text-slate-500 block">AFFECTED ASSET</span>
                    <span className="font-bold text-slate-100">DESKTOP-001</span>
                    <span className="text-[9px] text-cyan-400 block">10.10.4.112</span>
                  </div>
                  <div className="p-2 bg-[#0c1220] border border-red-800/60 rounded">
                    <span className="text-[9px] text-slate-500 block">ADVERSARY C2 IP</span>
                    <span className="font-bold text-red-400">198.51.100.24</span>
                    <span className="text-[9px] text-slate-400 block">FIN7 Infrastructure</span>
                  </div>
                  <div className="p-2 bg-[#0c1220] border border-amber-800/60 rounded">
                    <span className="text-[9px] text-slate-500 block">COMPROMISED USER</span>
                    <span className="font-bold text-amber-300">administrator</span>
                    <span className="text-[9px] text-slate-400 block">Privileged Domain</span>
                  </div>
                  <div className="p-2 bg-[#0c1220] border border-indigo-800/60 rounded">
                    <span className="text-[9px] text-slate-500 block">MALICIOUS PROCESS</span>
                    <span className="font-bold text-indigo-300">powershell.exe</span>
                    <span className="text-[9px] text-slate-400 block">Base64 Encoded Bypass</span>
                  </div>
                </div>
              </div>

              {/* Forensic Timeline */}
              <div className="space-y-2">
                <span className="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5 text-cyan-400" />
                  CHRONOLOGICAL FORENSIC TIMELINE
                </span>
                <div className="space-y-1.5 text-xs">
                  {activeInv.timeline?.map((t: any, idx: number) => (
                    <div
                      key={idx}
                      className="p-2 rounded bg-[#070b14] border border-[#16223b] flex items-start gap-2.5"
                    >
                      <span className="text-[10px] text-cyan-400 whitespace-nowrap">{t.time || t.timestamp}</span>
                      <span className="px-1.5 py-0.2 rounded text-[9px] bg-red-950 text-red-300 border border-red-900 uppercase">
                        {t.stage}
                      </span>
                      <span className="text-slate-300">{t.event || t.description}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Linked Evidence Items with Cryptographic Hashes */}
              <div className="space-y-2">
                <span className="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                  <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                  EVIDENCE REPOSITORY & INTEGRITY CHAIN
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                  {activeInv.evidence?.map((ev: any) => (
                    <div key={ev.id} className="p-2.5 rounded bg-[#070b14] border border-[#16223b] space-y-1">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-bold text-slate-200">{ev.id}</span>
                        <span className="text-emerald-400 font-bold">Trust: {ev.trustScore}%</span>
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">{ev.summary}</div>
                      <div className="text-[9px] text-slate-500 truncate font-mono">
                        SHA-256: {ev.contentHashSha256}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Analyst Notes Log & Submission */}
              <div className="space-y-2 pt-2 border-t border-[#182235]">
                <span className="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                  <MessageSquare className="w-3.5 h-3.5 text-cyan-400" />
                  ANALYST INVESTIGATION NOTES
                </span>

                <div className="space-y-1.5 max-h-40 overflow-y-auto no-scrollbar">
                  {activeInv.notes?.map((n: any, idx: number) => (
                    <div key={idx} className="p-2 rounded bg-[#070b14] border border-[#16223b] text-xs">
                      <div className="flex items-center justify-between text-[10px] text-slate-400 mb-0.5">
                        <span className="font-bold text-cyan-300">{n.author}</span>
                        <span>{n.timestamp}</span>
                      </div>
                      <div className="text-slate-200">{n.note}</div>
                    </div>
                  ))}
                </div>

                <div className="flex gap-2 pt-1">
                  <input
                    type="text"
                    value={newNote}
                    onChange={(e) => setNewNote(e.target.value)}
                    placeholder="Add forensic finding or containment update..."
                    className="flex-1 bg-[#060a12] border border-[#1e2d47] rounded px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    onKeyDown={(e) => e.key === 'Enter' && handleAddNote()}
                  />
                  <button
                    onClick={handleAddNote}
                    className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold flex items-center gap-1 transition-colors"
                  >
                    <Send className="w-3 h-3" />
                    <span>Post</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="lg:col-span-8 bg-[#0c1220] border border-[#182235] rounded-lg p-12 text-center text-slate-500">
            Select an investigation workspace from the left panel.
          </div>
        )}
      </div>

      {/* New Investigation Modal */}
      {createModalOpen && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-md w-full p-4 space-y-3 font-mono text-xs shadow-2xl">
            <h3 className="text-sm font-bold text-white border-b border-[#182235] pb-2">
              CREATE INVESTIGATION WORKSPACE
            </h3>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Case Title:</label>
              <input
                type="text"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g. Lateral Movement on SQL Tier"
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              />
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Priority:</label>
              <select
                value={newPriority}
                onChange={(e) => setNewPriority(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              >
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
              <button
                onClick={() => setCreateModalOpen(false)}
                className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#182542] text-slate-300 rounded"
              >
                Cancel
              </button>
              <button
                onClick={handleCreate}
                className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
              >
                Create Workspace
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
