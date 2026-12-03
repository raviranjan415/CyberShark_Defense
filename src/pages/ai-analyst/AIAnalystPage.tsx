import React, { useState } from 'react';
import { aiApi } from '../../services/api/ai';
import { AIInvestigationReport } from '../../types';
import { AIInvestigationCard } from '../../components/ai/AIInvestigationCard';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Bot, Sparkles, Send, ShieldAlert, FileText, CheckCircle2, Flame, Server, Bug } from 'lucide-react';
import { cn } from '../../utils/cn';

export const AIAnalystPage: React.FC = () => {
  const [query, setQuery] = useState("Summarize today's critical incidents.");
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [investigationReports, setInvestigationReports] = useState<AIInvestigationReport[]>([]);

  const suggestedQuestions = [
    "Summarize today's critical incidents.",
    "Show high-risk assets with active alerts.",
    "Show suspicious authentication activity.",
    "Which MITRE ATT&CK techniques appeared in the last 24h?",
    "Which critical CVEs require immediate remediation?",
  ];

  const handleAsk = async (q: string) => {
    if (!q.trim()) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const report = await aiApi.askAIAnalyst(q);
      setInvestigationReports((prev) => [report, ...prev]);
    } catch (err: any) {
      setErrorMsg(
        String(
          err?.response?.data?.detail ||
            err?.message ||
            'AI investigation request failed. Verify CyberShark AI backend connectivity.'
        )
      );
    } finally {
      setLoading(false);
    }
  };

  // Run initial investigation on first mount if empty
  React.useEffect(() => {
    if (investigationReports.length === 0) {
      handleAsk("Summarize today's critical incidents.");
    }
  }, []);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded text-cyan-400">
            <Bot className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                CYBERSHARK AI SOC ANALYST CONSOLE
              </h1>
              <span className="text-[10px] font-mono px-2 py-0.5 bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 rounded font-semibold">
                EVIDENCE-GROUNDED REASONING
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Specialized Tier-3 security investigation assistant grounded in multi-source telemetry, cryptographic hashes, and MITRE correlation.
            </p>
          </div>
        </div>
      </div>

      {/* Query Input Section */}
      <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleAsk(query);
          }}
          className="flex flex-col sm:flex-row items-center gap-2"
        >
          <div className="relative flex-1 w-full">
            <Sparkles className="w-4 h-4 text-cyan-400 absolute left-3 top-3" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Ask CyberShark AI to investigate an incident, asset, IP, or threat actor..."
              className="w-full bg-[#080d17] border border-[#1f2d47] text-slate-100 placeholder-slate-500 text-xs rounded-lg pl-9 pr-4 py-2.5 font-mono focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30"
            />
          </div>

          <Button
            type="submit"
            variant="primary"
            size="md"
            isLoading={loading}
            leftIcon={<Send className="w-3.5 h-3.5" />}
            className="w-full sm:w-auto"
          >
            Investigate
          </Button>
        </form>

        {/* Suggested Investigation Questions */}
        <div className="space-y-1.5 pt-1">
          <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">
            SUGGESTED SOC INVESTIGATION PROMPTS
          </span>
          <div className="flex flex-wrap gap-1.5">
            {suggestedQuestions.map((sq) => (
              <button
                key={sq}
                type="button"
                onClick={() => {
                  setQuery(sq);
                  handleAsk(sq);
                }}
                className="px-2.5 py-1 bg-[#080d17] hover:bg-[#121b2f] border border-[#182235] hover:border-cyan-500/50 rounded text-xs font-mono text-slate-300 transition-colors"
              >
                {sq}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Investigation Reports Stack */}
      <div className="space-y-4">
        {errorMsg && (
          <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 flex items-center justify-between gap-3">
            <span>
              <strong>AI Investigation Failed:</strong> {errorMsg}
            </span>
            <Button variant="secondary" size="xs" onClick={() => handleAsk(query)}>
              Retry
            </Button>
          </div>
        )}

        {loading && (
          <div className="bg-[#0e1526] border border-cyan-900/50 rounded-lg p-6 text-center animate-pulse">
            <LoadingSpinner size="md" text="CyberShark AI correlating telemetry streams and evaluating 9-dimensional evidence trust..." />
          </div>
        )}

        {!loading && !errorMsg && investigationReports.length === 0 && (
          <EmptyState
            title="No Investigation Reports Generated"
            description="Submit a security question above to run an evidence-grounded AI triage investigation."
          />
        )}

        {investigationReports.map((report) => (
          <AIInvestigationCard key={report.id} report={report} />
        ))}
      </div>
    </div>
  );
};
