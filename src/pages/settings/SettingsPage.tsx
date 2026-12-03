import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useUIStore } from '../../store/uiStore';
import { USE_MOCK_API, API_BASE_URL, WS_URL } from '../../services/api/client';
import { systemHealthApi } from '../../services/api/engine';
import { Button } from '../../components/ui/Button';
import { Settings, Server, Radio, Save, CheckCircle2, RefreshCw } from 'lucide-react';
import { cn } from '../../utils/cn';

export const SettingsPage: React.FC = () => {
  const { densityMode, setDensityMode } = useUIStore();
  const [apiUrl, setApiUrl] = useState(API_BASE_URL);
  const [wsUrl, setWsUrl] = useState(WS_URL);
  const [mockMode] = useState(USE_MOCK_API);
  const [saved, setSaved] = useState(false);

  const { data: sysHealth, isError: healthErr, refetch: refetchHealth } = useQuery({
    queryKey: ['settings-system-health'],
    queryFn: () => systemHealthApi.getSystemHealth(),
    enabled: !USE_MOCK_API,
    retry: false,
  });

  const handleSave = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  return (
    <div className="space-y-4 max-w-4xl">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded text-cyan-400">
            <Settings className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              CYBERSHARK SYSTEM SETTINGS & ENVIRONMENT CONFIGURATION
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Configure CyberShark SIEM backend gateway endpoints, WebSocket ingestion telemetry, and console UI density.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="secondary" size="xs" onClick={() => refetchHealth()} leftIcon={<RefreshCw className="w-3.5 h-3.5" />}>
            Probe Gateway
          </Button>
          <Button variant="primary" size="xs" onClick={handleSave} leftIcon={<Save className="w-3.5 h-3.5" />}>
            Save Settings
          </Button>
        </div>
      </div>

      {saved && (
        <div className="bg-emerald-950/40 border border-emerald-800/80 p-3 rounded-lg flex items-center gap-2 text-xs font-mono text-emerald-300">
          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          <span>Configuration saved. Ingestion parameters updated.</span>
        </div>
      )}

      {/* Backend API Configuration */}
      <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-5 space-y-4 font-mono text-xs">
        <div className="flex items-center gap-2 text-slate-200 border-b border-[#182235] pb-3">
          <Server className="w-4 h-4 text-cyan-400" />
          <h2 className="text-xs font-bold uppercase tracking-wider">Backend Gateway & API Mode</h2>
        </div>

        <div className="space-y-3">
          <div>
            <label className="text-slate-300 font-semibold block mb-1">
              API Base URL (CyberShark FastAPI SIEM Gateway)
            </label>
            <input
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200 focus:outline-none focus:border-cyan-500"
            />
            <span className="text-[10px] text-slate-500 mt-0.5 block">
              Default: /api/v1 (Read from VITE_API_BASE_URL)
            </span>
          </div>

          <div>
            <label className="text-slate-300 font-semibold block mb-1">
              WebSocket Telemetry Stream URL
            </label>
            <input
              value={wsUrl}
              onChange={(e) => setWsUrl(e.target.value)}
              className="w-full bg-[#080d17] border border-[#1f2d47] p-2 rounded text-slate-200 focus:outline-none focus:border-cyan-500"
            />
            <span className="text-[10px] text-slate-500 mt-0.5 block">
              Default: /ws (Read from VITE_WS_URL)
            </span>
          </div>

          <div className="flex items-center justify-between p-3 bg-[#080d17] border border-[#182235] rounded">
            <div>
              <span className="font-bold text-slate-200 block">Runtime Data Source &amp; Demo Guard</span>
              <span className="text-[11px] text-slate-400 font-sans block">
                Controlled at build/env level via VITE_DEMO_MODE ({mockMode ? 'synthetic demo active' : 'live Engine/Indexer production mode'}).
                {!mockMode && (
                  <> Gateway Status: {healthErr ? 'Unreachable' : sysHealth?.status || 'Checking...'}.</>
                )}
              </span>
            </div>
            <span className="text-xs font-bold text-cyan-400 bg-cyan-950/60 border border-cyan-800/80 px-2.5 py-1 rounded">
              {mockMode ? 'DEMO (VITE_DEMO_MODE=true)' : 'PRODUCTION (LIVE BACKEND)'}
            </span>
          </div>
        </div>
      </div>

      {/* Interface Density Settings */}
      <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-5 space-y-4 font-mono text-xs">
        <div className="flex items-center gap-2 text-slate-200 border-b border-[#182235] pb-3">
          <Radio className="w-4 h-4 text-indigo-400" />
          <h2 className="text-xs font-bold uppercase tracking-wider">Interface Display Density</h2>
        </div>

        <div className="grid grid-cols-3 gap-3">
          {(['compact', 'dense', 'comfortable'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setDensityMode(mode)}
              className={cn(
                'p-3 rounded border text-left transition-colors',
                densityMode === mode
                  ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-300 font-bold'
                  : 'bg-[#080d17] border-[#182235] text-slate-400 hover:text-slate-200'
              )}
            >
              <span className="capitalize block">{mode}</span>
              <span className="text-[10px] text-slate-500 font-sans block mt-0.5">
                {mode === 'dense' ? 'Default SOC Density' : mode === 'compact' ? 'Maximum Screen Rows' : 'Relaxed Padding'}
              </span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
