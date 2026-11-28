import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import {
  Server,
  Bug,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  ExternalLink,
  ShieldCheck,
  CheckCircle2,
} from 'lucide-react';

export const AssetsVulnerabilitiesPage: React.FC = () => {
  const [tab, setTab] = useState<'ASSETS' | 'VULNERABILITIES'>('ASSETS');
  const [assets, setAssets] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [astRes, vulnRes] = await Promise.all([
        apiClient.get('/assets'),
        apiClient.get('/vulnerabilities'),
      ]);
      setAssets(astRes.data);
      setVulns(vulnRes.data);
    } catch (e) {
      console.error('Failed to load assets & vulnerabilities:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Server className="w-5 h-5 text-cyan-400" />
              ASSETS AND VULNERABILITIES
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              ATTACK SURFACE POSTURE
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Enterprise endpoint inventory, open ports, software services, and correlated CVE exposures with CVSS scores and remediation plans.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1 bg-[#0c1220] p-1 rounded-lg border border-[#1e2d47]">
            <button
              onClick={() => setTab('ASSETS')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
                tab === 'ASSETS' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Server className="w-3.5 h-3.5" />
              <span>Assets ({assets.length})</span>
            </button>
            <button
              onClick={() => setTab('VULNERABILITIES')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
                tab === 'VULNERABILITIES' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Bug className="w-3.5 h-3.5" />
              <span>Vulnerabilities ({vulns.length})</span>
            </button>
          </div>
        </div>
      </div>

      {/* Assets Tab */}
      {tab === 'ASSETS' && (
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
          <div className="p-3 border-b border-[#182235] flex items-center justify-between">
            <span className="font-bold text-slate-100">MONITORED FLEET INVENTORY</span>
            <span className="text-[10px] text-slate-400">{assets.length} systems indexed</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2.5 px-3">Hostname & Type</th>
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Operating System</th>
                  <th className="py-2.5 px-3">Risk Score</th>
                  <th className="py-2.5 px-3">Evidence Trust</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Open Ports & Services</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {assets.map((a) => (
                  <tr key={a.id} className="hover:bg-[#121b2f] transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-bold text-slate-200">{a.hostname}</div>
                      <div className="text-[10px] text-cyan-400">{a.id} • {a.type}</div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{a.ip}</td>
                    <td className="py-2.5 px-3 text-slate-400">{a.os}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        a.riskScore > 70 ? 'bg-red-950 text-red-300 border border-red-800' :
                        a.riskScore > 30 ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                        'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      }`}>
                        Score {a.riskScore}/100
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-cyan-400 font-bold">{a.evidenceTrustScore}%</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        a.status === 'ONLINE' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                        'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}>
                        {a.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-[11px] text-slate-400 max-w-xs truncate">
                      {a.openPorts?.map((p: any) => `${p.port}/${p.protocol}`).join(', ') || 'None'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Vulnerabilities Tab */}
      {tab === 'VULNERABILITIES' && (
        <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
          <div className="p-3 border-b border-[#182235] flex items-center justify-between">
            <span className="font-bold text-slate-100">IDENTIFIED CVE EXPOSURES</span>
            <span className="text-[10px] text-slate-400">NVD & MITRE CVE database correlated</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2.5 px-3">CVE ID & Title</th>
                  <th className="py-2.5 px-3">CVSS Score</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Affected Assets</th>
                  <th className="py-2.5 px-3">Exploit Available</th>
                  <th className="py-2.5 px-3">Remediation Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]">
                {vulns.map((v) => (
                  <tr key={v.id} className="hover:bg-[#121b2f] transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-bold text-cyan-300">{v.cveId}</div>
                      <div className="text-[10px] text-slate-300 truncate max-w-sm">{v.title}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="px-2 py-0.5 rounded text-[10px] bg-red-950 text-red-300 border border-red-800 font-bold">
                        {v.cvssScore}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="px-1.5 py-0.2 rounded text-[10px] uppercase font-bold text-red-400">
                        {v.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">
                      {v.affectedAssetNames?.join(', ') || 'Internal Scope'}
                    </td>
                    <td className="py-2.5 px-3">
                      {v.exploitAvailable ? (
                        <span className="text-red-400 font-bold flex items-center gap-1">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          YES (PoC Active)
                        </span>
                      ) : (
                        <span className="text-slate-500">No known PoC</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 text-[11px] truncate max-w-md">
                      {v.remediationPlan}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
