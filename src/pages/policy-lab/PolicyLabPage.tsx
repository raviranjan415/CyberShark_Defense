import React, { useState, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../../services/api/client';
import { soarApi } from '../../services/api/soar';
import { detectionEngineApi, LogtestResponse } from '../../services/api/engine';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner } from '../../components/ui/LoadingStates';
import { FlaskConical, Play, AlertTriangle, Code2, Save, CheckCircle2, Terminal } from 'lucide-react';
import { cn } from '../../utils/cn';

export const PolicyLabPage: React.FC = () => {
  const [running, setRunning] = useState(false);
  const [activeTab, setActiveTab] = useState<'PARSER' | 'LOGTEST' | 'SIMULATION'>('PARSER');
  const [parserType, setParserType] = useState<'REGEX' | 'GROK' | 'JSON'>('GROK');
  const [parserName, setParserName] = useState('Custom Auth Extractor');
  const [sourcetype, setSourcetype] = useState('custom_auth');
  const [pattern, setPattern] = useState('%{IP:src_ip}.*user=%{USERNAME:user}.*action=%{WORD:action}');
  const [sampleLogs, setSampleLogs] = useState(
    '198.51.100.42 sshd user=alice action=failed\n10.0.0.15 sshd user=bob action=accepted'
  );
  const [testResult, setTestResult] = useState<any>(null);
  const [savedParsers, setSavedParsers] = useState<any[]>([]);
  const [parserMsg, setParserMsg] = useState<string | null>(null);

  // CyberShark Logtest state
  const [logtestEvent, setLogtestEvent] = useState(
    'Dec  1 14:22:01 db-prod-01 sshd[4821]: Failed password for invalid user admin from 203.0.113.55 port 51234 ssh2'
  );
  const [logtestFormat, setLogtestFormat] = useState('syslog');
  const [logtestLocation, setLogtestLocation] = useState('stdin');
  const [logtestToken, setLogtestToken] = useState<string | undefined>(undefined);
  const [logtestRunning, setLogtestRunning] = useState(false);
  const [logtestResult, setLogtestResult] = useState<LogtestResponse | null>(null);
  const [logtestError, setLogtestError] = useState<string | null>(null);

  const handleRunLogtest = async () => {
    if (!logtestEvent.trim()) return;
    setLogtestRunning(true);
    setLogtestError(null);
    try {
      const res = await detectionEngineApi.runLogtest({
        event: logtestEvent,
        logFormat: logtestFormat,
        location: logtestLocation || 'stdin',
        token: logtestToken,
      });
      setLogtestResult(res);
      if (res.token) setLogtestToken(res.token);
    } catch (e: any) {
      setLogtestError(String(e?.response?.data?.detail || e?.message || 'Logtest execution failed'));
    } finally {
      setLogtestRunning(false);
    }
  };

  const loadParsers = async () => {
    try {
      const res = await apiClient.get('/ingest/parsers');
      setSavedParsers(res.data || []);
    } catch {
      // ignore if user lacks view rights
    }
  };

  useEffect(() => {
    loadParsers();
  }, []);

  const handleTestParser = async () => {
    setParserMsg(null);
    try {
      const res = await apiClient.post('/ingest/parser/test', {
        parserType,
        pattern,
        sampleLogs: sampleLogs.split('\n').filter((l) => l.trim()),
      });
      setTestResult(res.data);
    } catch (e: any) {
      setParserMsg(String(e?.response?.data?.detail || e?.message || 'Parser evaluation failed'));
    }
  };

  const handleSaveParser = async () => {
    setParserMsg(null);
    try {
      await apiClient.post('/ingest/parsers', {
        name: parserName,
        sourcetype,
        parserType,
        pattern,
        sampleLog: sampleLogs.split('\n')[0] || '',
      });
      setParserMsg('Custom parser validated and saved.');
      loadParsers();
    } catch (e: any) {
      setParserMsg(String(e?.response?.data?.detail || e?.message || 'Save failed'));
    }
  };

  const { data: simulation, isLoading } = useQuery({
    queryKey: ['policy-simulation', 'SIM-001'],
    queryFn: () => soarApi.runPolicySimulation('SIM-001'),
    enabled: activeTab === 'SIMULATION',
  });

  const handleRunSimulation = async () => {
    setRunning(true);
    setTimeout(() => {
      setRunning(false);
    }, 500);
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-purple-950/60 border border-purple-800/80 rounded text-purple-400">
            <FlaskConical className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                PARSER LAB & POLICY TESTBENCH
              </h1>
              <span className="text-[10px] font-mono px-2 py-0.5 bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 rounded font-bold">
                LIVE REGEX / GROK / JSON PARSER TESTER
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Validate live Regex, Grok, and JSON field extraction rules against raw telemetry before deploying into ingestion.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-xs">
          <button
            onClick={() => setActiveTab('PARSER')}
            className={cn(
              'px-3 py-1.5 rounded border',
              activeTab === 'PARSER' ? 'bg-cyan-600 text-white border-cyan-500 font-bold' : 'bg-[#080d17] border-[#1f2d47] text-slate-400'
            )}
          >
            Live Parser Tester
          </button>
          <button
            onClick={() => setActiveTab('LOGTEST')}
            className={cn(
              'px-3 py-1.5 rounded border flex items-center gap-1.5',
              activeTab === 'LOGTEST' ? 'bg-cyan-600 text-white border-cyan-500 font-bold' : 'bg-[#080d17] border-[#1f2d47] text-slate-400'
            )}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>CyberShark Logtest</span>
          </button>
          <button
            onClick={() => setActiveTab('SIMULATION')}
            className={cn(
              'px-3 py-1.5 rounded border',
              activeTab === 'SIMULATION' ? 'bg-cyan-600 text-white border-cyan-500 font-bold' : 'bg-[#080d17] border-[#1f2d47] text-slate-400'
            )}
          >
            Policy What-If Lab
          </button>
        </div>
      </div>

      {activeTab === 'PARSER' && (
        <div className="space-y-4 font-mono text-xs">
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Parser Name</label>
                <input
                  value={parserName}
                  onChange={(e) => setParserName(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] rounded p-2 text-slate-100"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Target Sourcetype</label>
                <input
                  value={sourcetype}
                  onChange={(e) => setSourcetype(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] rounded p-2 text-slate-100"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Parser Engine</label>
                <select
                  value={parserType}
                  onChange={(e) => setParserType(e.target.value as 'REGEX' | 'GROK' | 'JSON')}
                  className="w-full bg-[#080d17] border border-[#1f2d47] rounded p-2 text-slate-100"
                >
                  <option value="GROK">Grok Expression</option>
                  <option value="REGEX">Named Python Regex</option>
                  <option value="JSON">JSON Object Parser</option>
                </select>
              </div>
            </div>

            {parserType !== 'JSON' && (
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Extraction Pattern</label>
                <input
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  className="w-full bg-[#060a12] border border-[#1f2d47] rounded p-2 text-cyan-300"
                />
              </div>
            )}

            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Sample Raw Log Lines (one per line)</label>
              <textarea
                rows={4}
                value={sampleLogs}
                onChange={(e) => setSampleLogs(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1f2d47] rounded p-2 text-slate-200"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary" size="xs" onClick={handleTestParser} leftIcon={<Code2 className="w-3.5 h-3.5" />}>
                Test Field Extraction
              </Button>
              <Button variant="secondary" size="xs" onClick={handleSaveParser} leftIcon={<Save className="w-3.5 h-3.5" />}>
                Save Custom Parser
              </Button>
              {parserMsg && (
                <span className="text-emerald-300 flex items-center gap-1 ml-2">
                  <CheckCircle2 className="w-3.5 h-3.5" /> {parserMsg}
                </span>
              )}
            </div>
          </div>

          {testResult && (
            <div className="bg-[#0c1220] border border-cyan-800/80 rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between border-b border-[#182235] pb-2">
                <span className="font-bold text-cyan-300">
                  EXTRACTION RESULTS ({testResult.matchedLines}/{testResult.totalLines} lines matched)
                </span>
                {testResult.compiledRegex && (
                  <code className="text-[10px] text-slate-400">{testResult.compiledRegex}</code>
                )}
              </div>
              <div className="space-y-2">
                {(testResult.rows || []).map((row: any) => (
                  <div key={row.lineNumber} className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Line {row.lineNumber}</span>
                      <span className={row.matched ? 'text-emerald-400 font-bold' : 'text-red-400 font-bold'}>
                        {row.matched ? 'MATCHED' : row.error || 'NO MATCH'}
                      </span>
                    </div>
                    {row.fields && (
                      <pre className="text-[11px] text-cyan-200 overflow-x-auto">
                        {JSON.stringify(row.fields, null, 2)}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {savedParsers.length > 0 && (
            <div className="bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-2">
              <div className="font-bold text-slate-200">SAVED CUSTOM PARSERS ({savedParsers.length})</div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {savedParsers.map((p) => (
                  <div key={p.id} className="p-2.5 bg-[#080d17] border border-[#182235] rounded">
                    <div className="flex justify-between">
                      <strong className="text-cyan-300">{p.name}</strong>
                      <span className="text-slate-400">{p.parserType} / {p.sourcetype}</span>
                    </div>
                    <code className="text-[10px] text-slate-400 block mt-1 truncate">{p.pattern}</code>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'LOGTEST' && (
        <div className="space-y-4 font-mono text-xs">
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
              <span className="font-bold text-slate-200 uppercase">
                CyberShark Engine Real-Time Decoder &amp; Rule Logtest
              </span>
              {logtestToken && (
                <div className="flex items-center gap-2 text-[10px] text-cyan-300">
                  <span>Session Token: {logtestToken.slice(0, 14)}...</span>
                  <button
                    onClick={() => setLogtestToken(undefined)}
                    className="underline text-slate-400 hover:text-white"
                  >
                    Reset Session
                  </button>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Log Format</label>
                <select
                  value={logtestFormat}
                  onChange={(e) => setLogtestFormat(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] rounded p-2 text-slate-100"
                >
                  <option value="syslog">syslog</option>
                  <option value="json">json</option>
                  <option value="audit">audit</option>
                  <option value="windows">windows</option>
                  <option value="apache">apache</option>
                  <option value="full_command">full_command</option>
                </select>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Source Location</label>
                <input
                  value={logtestLocation}
                  onChange={(e) => setLogtestLocation(e.target.value)}
                  className="w-full bg-[#080d17] border border-[#1f2d47] rounded p-2 text-slate-100"
                />
              </div>
            </div>

            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Raw Event Line to Evaluate</label>
              <textarea
                rows={4}
                value={logtestEvent}
                onChange={(e) => setLogtestEvent(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1f2d47] rounded p-2 text-cyan-200"
              />
            </div>

            <div className="flex items-center gap-2">
              <Button
                variant="primary"
                size="xs"
                isLoading={logtestRunning}
                onClick={handleRunLogtest}
                leftIcon={<Play className="w-3.5 h-3.5" />}
              >
                Run Engine Logtest
              </Button>
            </div>
          </div>

          {logtestError && (
            <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-red-200 flex items-center justify-between">
              <span>Logtest API Error: {logtestError}</span>
              <button onClick={handleRunLogtest} className="underline">Retry</button>
            </div>
          )}

          {logtestResult && (
            <div className="bg-[#0c1220] border border-[#1f2d47] rounded-lg p-4 space-y-3">
              {!logtestResult.engine_connected && (
                <div className="p-2.5 bg-amber-950/40 border border-amber-800/70 rounded text-amber-200 flex items-center justify-between">
                  <span>
                    <strong>CyberShark Engine Logtest Offline:</strong> {logtestResult.engine_error || 'Engine daemon unreachable.'}
                  </span>
                  <button onClick={handleRunLogtest} className="underline">Retry</button>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#182235] pb-2">
                <span className="font-bold text-cyan-300">ENGINE EVALUATION TRACE</span>
                <span
                  className={cn(
                    'px-2 py-0.5 rounded text-[10px] font-bold border',
                    logtestResult.alert
                      ? 'bg-red-950 text-red-300 border-red-800'
                      : 'bg-slate-900 text-slate-300 border-slate-700'
                  )}
                >
                  {logtestResult.alert ? 'ALERT TRIGGERED' : 'NO ALERT GENERATED'}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="p-3 bg-[#080d17] border border-[#182235] rounded space-y-1">
                  <span className="text-[10px] text-slate-400 uppercase font-bold block">Matched Decoder</span>
                  <div className="text-cyan-300 font-bold">{logtestResult.decoder?.name || 'None matched'}</div>
                  <div className="text-[11px] text-slate-400">Phase: {logtestResult.decoder?.phase || '—'}</div>
                </div>
                <div className="p-3 bg-[#080d17] border border-[#182235] rounded space-y-1">
                  <span className="text-[10px] text-slate-400 uppercase font-bold block">Matched Rule</span>
                  <div className="text-slate-100 font-bold">
                    {logtestResult.rule?.id ? `Rule ${logtestResult.rule.id} (Level ${logtestResult.rule.level ?? 0})` : 'No rule fired'}
                  </div>
                  <div className="text-[11px] text-slate-300">{logtestResult.rule?.description || '—'}</div>
                </div>
              </div>

              {logtestResult.decodedFields && Object.keys(logtestResult.decodedFields).length > 0 && (
                <div>
                  <span className="text-[10px] text-slate-400 uppercase font-bold block mb-1">Extracted Fields</span>
                  <pre className="p-2.5 bg-[#060a12] border border-[#182235] rounded text-[11px] text-cyan-200 overflow-x-auto">
                    {JSON.stringify(logtestResult.decodedFields, null, 2)}
                  </pre>
                </div>
              )}

              {logtestResult.messages && logtestResult.messages.length > 0 && (
                <div>
                  <span className="text-[10px] text-slate-400 uppercase font-bold block mb-1">Engine Messages</span>
                  <ul className="p-2.5 bg-[#060a12] border border-[#182235] rounded text-[11px] text-slate-300 space-y-1">
                    {logtestResult.messages.map((m, idx) => (
                      <li key={idx}>• {m}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeTab === 'SIMULATION' && (
        <div className="space-y-4">
          <div className="flex justify-end">
            <Button
              variant="primary"
              size="xs"
              onClick={handleRunSimulation}
              isLoading={running}
              leftIcon={<Play className="w-3.5 h-3.5" />}
            >
              Re-run Simulation
            </Button>
          </div>
          {isLoading ? (
            <LoadingSpinner size="lg" text="Loading policy simulation..." />
          ) : simulation ? (
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 font-mono text-xs space-y-2">
              <h2 className="text-sm font-bold text-slate-100 font-sans">{simulation.title}</h2>
              <p className="text-slate-300 font-sans">{simulation.scenarioDescription}</p>
            </div>
          ) : (
            <div className="p-4 bg-[#0e1526] border border-[#1f2d47] rounded text-xs text-slate-400 font-mono flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" /> Switch to Live Parser Tester to test custom ingestion rules.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
