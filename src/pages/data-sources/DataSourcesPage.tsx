import React, { useState, useEffect } from 'react';
import { apiClient } from '../../services/api/client';
import {
  Database,
  Cloud,
  Terminal,
  Radio,
  ShieldCheck,
  Globe2,
  Plus,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Activity,
  Layers,
  ArrowRight,
  Code2,
} from 'lucide-react';

export const DataSourcesPage: React.FC = () => {
  const [connectors, setConnectors] = useState<any[]>([]);
  const [selectedCategory, setSelectedCategory] = useState<string>('All');
  const [loading, setLoading] = useState(true);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [step, setStep] = useState(1);

  // Wizard state
  const [wizType, setWizType] = useState('AWS_CLOUDTRAIL');
  const [wizName, setWizName] = useState('AWS Production CloudTrail');
  const [wizCategory, setWizCategory] = useState('Cloud');
  const [testResult, setTestResult] = useState<any>(null);
  const [testing, setTesting] = useState(false);

  const categories = [
    { label: 'All', icon: Database },
    { label: 'Cloud', icon: Cloud },
    { label: 'Operating systems', icon: Terminal },
    { label: 'Network', icon: Radio },
    { label: 'Security products', icon: ShieldCheck },
    { label: 'Applications', icon: Globe2 },
  ];

  const fetchConnectors = async () => {
    setLoading(true);
    try {
      const res = await apiClient.get('/connectors');
      setConnectors(res.data);
    } catch (e) {
      console.error('Failed to load connectors:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchConnectors();
  }, []);

  const handleTestConnection = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await apiClient.post('/connectors/test-connection', {
        type: wizType,
        category: wizCategory,
        config: { region: 'us-east-1' },
      });
      setTestResult(res.data);
      setStep(3);
    } catch (e) {
      alert('Connection test failed');
    } finally {
      setTesting(false);
    }
  };

  const handleSaveConnector = async () => {
    try {
      await apiClient.post('/connectors', {
        name: wizName,
        type: wizType,
        category: wizCategory,
        config: {},
        parser: testResult?.recommendedParser || 'json_generic',
      });
      setWizardOpen(false);
      setStep(1);
      fetchConnectors();
      alert('Data connector provisioned and online');
    } catch (e) {
      alert('Failed to save connector');
    }
  };

  const filteredConnectors = selectedCategory === 'All'
    ? connectors
    : connectors.filter((c) => (c.category || '').toLowerCase() === selectedCategory.toLowerCase());

  return (
    <div className="p-4 space-y-3 max-w-[1700px] mx-auto text-slate-200 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#182235] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              <Database className="w-5 h-5 text-cyan-400" />
              DATA SOURCES & ONBOARDING (ADD DATA)
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 border border-cyan-800 text-cyan-300">
              5 INGESTION CATEGORIES
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Centralized Splunk Add Data experience: Cloud, OS, Network, Security Products, and Applications with real connection testing and schema mapping.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => {
              setWizardOpen(true);
              setStep(1);
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold shadow-sm transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Data Source</span>
          </button>
        </div>
      </div>

      {/* Category Navigation Pills */}
      <div className="flex items-center gap-1.5 overflow-x-auto pb-1 no-scrollbar">
        {categories.map((cat) => {
          const Icon = cat.icon;
          return (
            <button
              key={cat.label}
              onClick={() => setSelectedCategory(cat.label)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs transition-colors whitespace-nowrap ${
                selectedCategory === cat.label
                  ? 'bg-cyan-600 text-white border-cyan-500 font-bold'
                  : 'bg-[#0c1220] border-[#1e2d47] text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{cat.label}</span>
            </button>
          );
        })}
      </div>

      {/* Connectors Table */}
      <div className="bg-[#0c1220] border border-[#182235] rounded-lg overflow-hidden">
        <div className="p-3 border-b border-[#182235] flex items-center justify-between">
          <span className="font-bold text-slate-100">CONFIGURED INGESTION CONNECTORS</span>
          <span className="text-[10px] text-slate-400">{filteredConnectors.length} active channels</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-[#080d17] border-b border-[#182235] text-slate-400 text-[11px]">
              <tr>
                <th className="py-2.5 px-3">Connector Name</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Type / Parser</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Throughput (EPS)</th>
                <th className="py-2.5 px-3">Stream Lag</th>
                <th className="py-2.5 px-3">Events Processed</th>
                <th className="py-2.5 px-3">Health Diagnostics</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]">
              {filteredConnectors.map((c) => (
                <tr key={c.id} className="hover:bg-[#121b2f] transition-colors">
                  <td className="py-2.5 px-3">
                    <div className="font-bold text-slate-200">{c.name}</div>
                    <div className="text-[10px] text-cyan-400">{c.id}</div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{c.category}</td>
                  <td className="py-2.5 px-3">
                    <span className="px-1.5 py-0.2 rounded text-[10px] bg-[#16223b] text-cyan-300 border border-[#223354]">
                      {c.type}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold flex items-center gap-1 w-fit">
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                      {c.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-cyan-400 font-bold">{c.eps} EPS</td>
                  <td className="py-2.5 px-3 text-slate-300">{c.lagSeconds}s</td>
                  <td className="py-2.5 px-3 text-slate-200 font-bold">{c.eventsProcessed?.toLocaleString()}</td>
                  <td className="py-2.5 px-3 text-slate-400 text-[11px] truncate max-w-xs">
                    {c.healthDetails || 'Normal operational stream'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Data Wizard Modal */}
      {wizardOpen && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0c1220] border border-[#1f2d47] rounded-xl max-w-2xl w-full p-4 space-y-4 font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#182235] pb-2.5">
              <div className="flex items-center gap-2">
                <Database className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-white">DATA ONBOARDING WIZARD — STEP {step} OF 3</span>
              </div>
              <button onClick={() => setWizardOpen(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            {/* Step 1: Select Type & Category */}
            {step === 1 && (
              <div className="space-y-3">
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Connector Name:</label>
                  <input
                    type="text"
                    value={wizName}
                    onChange={(e) => setWizName(e.target.value)}
                    className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Category:</label>
                    <select
                      value={wizCategory}
                      onChange={(e) => setWizCategory(e.target.value)}
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                    >
                      <option value="Cloud">Cloud</option>
                      <option value="Operating systems">Operating systems</option>
                      <option value="Network">Network</option>
                      <option value="Security products">Security products</option>
                      <option value="Applications">Applications</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[10px] text-slate-400 block mb-1">Connector Type:</label>
                    <select
                      value={wizType}
                      onChange={(e) => setWizType(e.target.value)}
                      className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
                    >
                      <option value="AWS_CLOUDTRAIL">AWS CloudTrail</option>
                      <option value="WINDOWS_EVENT">Windows Event Log</option>
                      <option value="LINUX_AUTH">Linux Syslog / Auth</option>
                      <option value="WAZUH">Wazuh EDR Manager</option>
                      <option value="NGINX">Nginx Web Server</option>
                      <option value="FIREWALL">Firewall / CEF Syslog</option>
                    </select>
                  </div>
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button
                    onClick={() => setWizardOpen(false)}
                    className="px-3 py-1.5 bg-[#121b2f] text-slate-300 rounded"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={() => setStep(2)}
                    className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
                  >
                    Next: Test Connection →
                  </button>
                </div>
              </div>
            )}

            {/* Step 2: Connection Testing */}
            {step === 2 && (
              <div className="space-y-3">
                <div className="p-3 bg-[#070b14] rounded border border-[#16223b] space-y-1">
                  <span className="font-bold text-slate-200">Credential & Endpoint Verification</span>
                  <p className="text-[11px] text-slate-400">
                    Testing TLS handshake, authentication tokens, and initial event availability.
                  </p>
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button
                    onClick={() => setStep(1)}
                    className="px-3 py-1.5 bg-[#121b2f] text-slate-300 rounded"
                  >
                    Back
                  </button>
                  <button
                    onClick={handleTestConnection}
                    disabled={testing}
                    className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
                  >
                    {testing ? 'Testing Endpoint...' : 'Validate Connection'}
                  </button>
                </div>
              </div>
            )}

            {/* Step 3: Sample Event Preview & Field Mapping */}
            {step === 3 && testResult && (
              <div className="space-y-3">
                <div className="p-2.5 bg-emerald-950/40 border border-emerald-800 rounded flex items-center justify-between text-emerald-300">
                  <span className="font-bold flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4" />
                    Connection Validated ({testResult.latencyMs}ms latency)
                  </span>
                  <span className="text-[10px]">Parser: {testResult.recommendedParser}</span>
                </div>

                <div>
                  <span className="text-[10px] text-slate-400 uppercase font-bold block mb-1">
                    Sample Ingested Event Preview:
                  </span>
                  <pre className="p-3 bg-[#060a12] border border-[#1e2d47] rounded text-cyan-200 overflow-x-auto text-[10px] max-h-48">
                    {JSON.stringify(testResult.sampleEvent, null, 2)}
                  </pre>
                </div>

                <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
                  <button
                    onClick={() => setStep(2)}
                    className="px-3 py-1.5 bg-[#121b2f] text-slate-300 rounded"
                  >
                    Back
                  </button>
                  <button
                    onClick={handleSaveConnector}
                    className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold"
                  >
                    Deploy Connector
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
