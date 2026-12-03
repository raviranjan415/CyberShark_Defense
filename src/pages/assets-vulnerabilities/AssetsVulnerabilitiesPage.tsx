import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  assetsApi,
  AssetInventoryResponse,
  AssetFimResponse,
  InventoryModuleMetadata,
} from '../../services/api/assets';
import { vulnerabilitiesApi, LiveVulnerability } from '../../services/api/vulnerabilities';
import {
  Server,
  Bug,
  AlertTriangle,
  RefreshCw,
  ExternalLink,
  Layers,
  FileSearch,
  Play,
} from 'lucide-react';

export const AssetsVulnerabilitiesPage: React.FC = () => {
  const [tab, setTab] = useState<'ASSETS' | 'VULNERABILITIES' | 'INVENTORY'>('ASSETS');
  const [assets, setAssets] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [liveVulns, setLiveVulns] = useState<LiveVulnerability[]>([]);
  const [indexerConnected, setIndexerConnected] = useState<boolean>(true);
  const [indexerError, setIndexerError] = useState<string | null>(null);
  const [modules, setModules] = useState<InventoryModuleMetadata[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string>('');
  const [selectedInv, setSelectedInv] = useState<AssetInventoryResponse | null>(null);
  const [selectedFim, setSelectedFim] = useState<AssetFimResponse | null>(null);
  const [invLoading, setInvLoading] = useState(false);
  const [fimScanning, setFimScanning] = useState(false);
  const [fimStatusMsg, setFimStatusMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const fetchData = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [astRes, vulnRes, liveRes, modRes] = await Promise.all([
        assetsApi.getAssets(),
        vulnerabilitiesApi.getVulnerabilities(),
        vulnerabilitiesApi.getLiveVulnerabilities({ page: 1, size: 100 }).catch((e) => ({
          indexer_connected: false,
          indexer_error: String(e?.response?.data?.detail || e?.message || 'Indexer unreachable'),
          total: 0,
          vulnerabilities: [],
        })),
        assetsApi.getInventoryModules().catch(() => ({ modules: [], total: 0 })),
      ]);
      setAssets(astRes);
      setVulns(vulnRes);
      setLiveVulns(liveRes.vulnerabilities || []);
      setIndexerConnected(Boolean(liveRes.indexer_connected));
      setIndexerError(liveRes.indexer_error || null);
      setModules(modRes.modules || []);
      if (astRes.length > 0 && !selectedAssetId) {
        setSelectedAssetId(astRes[0].id);
      }
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load assets & vulnerabilities'));
    } finally {
      setLoading(false);
    }
  };

  const fetchAssetDeepInventory = async (astId: string) => {
    if (!astId) return;
    setInvLoading(true);
    try {
      const [invData, fimData] = await Promise.all([
        assetsApi.getAssetInventory(astId),
        assetsApi.getAssetFim(astId, { limit: 100 }),
      ]);
      setSelectedInv(invData);
      setSelectedFim(fimData);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to fetch asset Syscollector/FIM'));
    } finally {
      setInvLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  useEffect(() => {
    if (tab === 'INVENTORY' && selectedAssetId) {
      fetchAssetDeepInventory(selectedAssetId);
    }
  }, [tab, selectedAssetId]);

  const handleRunFimScan = async () => {
    if (!selectedAssetId) return;
    setFimScanning(true);
    setFimStatusMsg(null);
    try {
      const res = await assetsApi.triggerFimScan(selectedAssetId);
      setFimStatusMsg(
        res.triggered
          ? `FIM integrity scan queued for ${selectedAssetId}.`
          : `FIM scan unavailable: ${res.engine_error || 'CyberShark Engine offline'}`
      );
      await fetchAssetDeepInventory(selectedAssetId);
    } catch (e: any) {
      setFimStatusMsg(String(e?.response?.data?.detail || e?.message || 'FIM scan request failed'));
    } finally {
      setFimScanning(false);
    }
  };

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
          <button
            onClick={fetchData}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#0c1220] hover:bg-[#121b2f] border border-[#1e2d47] rounded text-slate-300"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh</span>
          </button>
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
              <span>Vulnerabilities ({liveVulns.length || vulns.length})</span>
            </button>
            <button
              onClick={() => setTab('INVENTORY')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
                tab === 'INVENTORY' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Syscollector &amp; FIM</span>
            </button>
          </div>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-red-200 flex items-center justify-between">
          <span>{errorMsg}</span>
          <button onClick={fetchData} className="underline text-red-300 hover:text-white">Retry</button>
        </div>
      )}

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
                      <Link to={`/assets/${a.id}`} className="font-bold text-cyan-300 hover:underline inline-flex items-center gap-1">
                        {a.hostname} <ExternalLink className="w-3 h-3" />
                      </Link>
                      <div className="text-[10px] text-slate-400">{a.id} • {a.type}</div>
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
        <div className="space-y-3">
          {!indexerConnected && (
            <div className="p-3 bg-amber-950/40 border border-amber-800/70 rounded-lg text-amber-200 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>
                  <strong>CyberShark Indexer Vulnerability Feed Offline:</strong> {indexerError || 'Indexer unreachable'}. Showing local database findings if present.
                </span>
              </div>
              <button onClick={fetchData} className="underline text-amber-300 hover:text-white shrink-0">Retry</button>
            </div>
          )}

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
            <div className="p-3 border-b border-[#182235] flex items-center justify-between">
              <span className="font-bold text-slate-100">
                {liveVulns.length > 0 ? 'LIVE CYBERSHARK INDEXER CVE FINDINGS' : 'IDENTIFIED CVE EXPOSURES'}
              </span>
              <span className="text-[10px] text-slate-400">
                {liveVulns.length > 0 ? `${liveVulns.length} live CVE detection(s)` : `${vulns.length} stored finding(s)`}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
                  <tr>
                    <th className="py-2.5 px-3">CVE ID &amp; Title</th>
                    <th className="py-2.5 px-3">CVSS Score</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Affected Assets / Package</th>
                    <th className="py-2.5 px-3">Status / Exploit</th>
                    <th className="py-2.5 px-3">Fix / Remediation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#182235]">
                  {liveVulns.length > 0 ? (
                    liveVulns.map((v) => (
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
                        <td className="py-2.5 px-3 uppercase font-bold text-red-400 text-[10px]">{v.severity}</td>
                        <td className="py-2.5 px-3 text-slate-300">
                          <div>{v.affectedAssetName || v.affectedAgentId || 'Endpoint'}</div>
                          {v.packageName && (
                            <div className="text-[10px] text-cyan-400">
                              {v.packageName} {v.packageVersion || ''}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">{v.status}</td>
                        <td className="py-2.5 px-3 text-slate-300 text-[11px]">
                          {v.fixVersion ? `Upgrade to ${v.fixVersion}` : 'Inspect advisory'}
                        </td>
                      </tr>
                    ))
                  ) : vulns.length > 0 ? (
                    vulns.map((v) => (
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
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-500">
                        0 vulnerabilities indexed across monitored endpoints.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Tab 3: Syscollector Inventory & FIM */}
      {tab === 'INVENTORY' && (
        <div className="space-y-3">
          {modules.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 bg-[#0c1220] border border-[#182235] p-3 rounded-lg">
              <span className="text-slate-400 font-bold uppercase">Pluggable Collectors:</span>
              {modules.map((m) => (
                <span key={m.moduleId} className="px-2 py-0.5 bg-cyan-950/60 border border-cyan-800 rounded text-cyan-300">
                  {m.displayName} v{m.version} ({m.capabilities.join(', ')})
                </span>
              ))}
            </div>
          )}

          <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
              <div className="flex items-center gap-2">
                <FileSearch className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-slate-100">ENDPOINT SYSCOLLECTOR &amp; FILE INTEGRITY</span>
                <select
                  value={selectedAssetId}
                  onChange={(e) => setSelectedAssetId(e.target.value)}
                  className="bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1 text-cyan-300"
                >
                  {assets.length === 0 && <option value="">No enrolled assets</option>}
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.hostname} ({a.id})
                    </option>
                  ))}
                </select>
              </div>
              {selectedAssetId && (
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleRunFimScan}
                    disabled={fimScanning}
                    className="inline-flex items-center gap-1 px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold disabled:opacity-50"
                  >
                    <Play className="w-3 h-3" />
                    <span>{fimScanning ? 'Triggering...' : 'Run FIM Scan'}</span>
                  </button>
                  <Link
                    to={`/assets/${selectedAssetId}`}
                    className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-cyan-300"
                  >
                    <span>Open Full Asset Drawer</span>
                    <ExternalLink className="w-3 h-3" />
                  </Link>
                </div>
              )}
            </div>

            {fimStatusMsg && (
              <div className="p-2 bg-cyan-950/40 border border-cyan-800 rounded text-cyan-200">{fimStatusMsg}</div>
            )}

            {selectedInv && !selectedInv.engine_connected && (
              <div className="p-2.5 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 flex items-center justify-between">
                <span>
                  CyberShark Engine offline for {selectedAssetId}: {selectedInv.engine_error || 'Engine unreachable'}
                </span>
                <button onClick={() => fetchAssetDeepInventory(selectedAssetId)} className="underline">Retry</button>
              </div>
            )}

            {invLoading ? (
              <div className="py-6 text-center text-slate-400">Querying Syscollector &amp; FIM inventory...</div>
            ) : selectedInv ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-6 gap-2">
                  <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded">
                    <span className="text-[10px] text-slate-500 block">PACKAGES</span>
                    <span className="text-lg font-bold text-cyan-300">{selectedInv.inventory.summary.packagesCount}</span>
                  </div>
                  <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded">
                    <span className="text-[10px] text-slate-500 block">OPEN PORTS</span>
                    <span className="text-lg font-bold text-indigo-300">{selectedInv.inventory.summary.portsCount}</span>
                  </div>
                  <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded">
                    <span className="text-[10px] text-slate-500 block">PROCESSES</span>
                    <span className="text-lg font-bold text-emerald-300">{selectedInv.inventory.summary.processesCount}</span>
                  </div>
                  <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded">
                    <span className="text-[10px] text-slate-500 block">NET INTERFACES</span>
                    <span className="text-lg font-bold text-slate-200">{selectedInv.inventory.summary.netifaceCount}</span>
                  </div>
                  <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded">
                    <span className="text-[10px] text-slate-500 block">HOTFIXES</span>
                    <span className="text-lg font-bold text-amber-300">{selectedInv.inventory.summary.hotfixesCount}</span>
                  </div>
                  <div className="bg-[#080d17] border border-[#182235] p-2.5 rounded">
                    <span className="text-[10px] text-slate-500 block">FIM ENTRIES</span>
                    <span className="text-lg font-bold text-cyan-400">{selectedFim?.total ?? 0}</span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="py-6 text-center text-slate-500">Select an endpoint to inspect its live inventory.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
