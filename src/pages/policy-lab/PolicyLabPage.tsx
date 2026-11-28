import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { soarApi } from '../../services/api/soar';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner } from '../../components/ui/LoadingStates';
import { FlaskConical, Play, AlertTriangle, ShieldCheck, ArrowRight, Sparkles } from 'lucide-react';
import { cn } from '../../utils/cn';

export const PolicyLabPage: React.FC = () => {
  const [running, setRunning] = useState(false);
  const [simulationCompleted, setSimulationCompleted] = useState(true);

  const { data: simulation, isLoading } = useQuery({
    queryKey: ['policy-simulation', 'SIM-001'],
    queryFn: () => soarApi.runPolicySimulation('SIM-001'),
  });

  const handleRunSimulation = async () => {
    setRunning(true);
    setTimeout(() => {
      setRunning(false);
      setSimulationCompleted(true);
    }, 700);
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
                POLICY SIMULATION & WHAT-IF THREAT LAB
              </h1>
              <span className="text-[10px] font-mono px-2 py-0.5 bg-amber-950/80 border border-amber-800/80 text-amber-300 rounded font-bold">
                PROTOTYPE SIMULATION
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Simulate enterprise risk trajectories, adversary propagation models, and policy adjustments before real-world enforcement.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            size="xs"
            onClick={handleRunSimulation}
            isLoading={running}
            leftIcon={<Play className="w-3.5 h-3.5" />}
          >
            Re-run Monte Carlo Simulation
          </Button>
        </div>
      </div>

      {/* Prototype Simulation Warning Notice */}
      <div className="bg-amber-950/30 border border-amber-800/60 rounded-lg p-3 flex items-center gap-2.5 text-xs text-amber-300 font-mono">
        <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
        <span>
          <strong>DISCLAIMER:</strong> Simulation projections are synthetic probabilistic estimates based on observed EDR telemetry, CVSS metrics, and historical threat actor tooling.
        </span>
      </div>

      {/* Simulation Scenario Box */}
      {isLoading ? (
        <LoadingSpinner size="lg" text="Running risk simulation matrix..." />
      ) : simulation ? (
        <div className="space-y-4 font-mono text-xs">
          {/* Scenario Header Card */}
          <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-5 space-y-4">
            <div>
              <span className="text-[10px] text-cyan-400 uppercase tracking-wider block mb-1">
                ACTIVE WHAT-IF SCENARIO: {simulation.id}
              </span>
              <h2 className="text-sm font-bold text-slate-100 font-sans">{simulation.title}</h2>
              <p className="text-xs text-slate-300 font-sans mt-1.5 leading-relaxed bg-[#080d17] border border-[#182235] rounded p-3">
                {simulation.scenarioDescription}
              </p>
            </div>

            {/* Before vs After Risk Comparison */}
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
              <div className="bg-[#080d17] p-3 rounded border border-[#182235]">
                <span className="text-slate-500 text-[10px] block uppercase">Current Baseline Risk</span>
                <span className="text-lg font-bold text-amber-400">{simulation.currentRiskScore}/100</span>
                <span className="text-[10px] text-slate-500 block mt-0.5">Medium Posture</span>
              </div>

              <div className="bg-[#080d17] p-3 rounded border border-red-900/60">
                <span className="text-red-400 text-[10px] font-bold block uppercase">Simulated 72h Residual Risk</span>
                <span className="text-lg font-bold text-red-400">{simulation.simulatedRiskScore}/100</span>
                <span className="text-[10px] text-red-300 block mt-0.5">+26 pts (Critical Exposure)</span>
              </div>

              <div className="bg-[#080d17] p-3 rounded border border-[#182235]">
                <span className="text-slate-500 text-[10px] block uppercase">Projected Compromised Assets</span>
                <span className="text-lg font-bold text-cyan-300">{simulation.affectedAssetCount} hosts</span>
                <span className="text-[10px] text-slate-500 block mt-0.5">DMZ & Finance Subnets</span>
              </div>

              <div className="bg-[#080d17] p-3 rounded border border-[#182235]">
                <span className="text-slate-500 text-[10px] block uppercase">Evidence Grounding Confidence</span>
                <span className="text-lg font-bold text-emerald-400">{simulation.evidenceConfidence}%</span>
                <span className="text-[10px] text-slate-500 block mt-0.5">Based on EV-10250</span>
              </div>
            </div>
          </div>

          {/* Assumptions & Projected Attack Steps */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Simulation Assumptions */}
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
                Adversary Simulation Assumptions
              </h3>
              <ul className="space-y-1.5">
                {simulation.simulationAssumptions.map((ass, idx) => (
                  <li key={idx} className="p-2.5 bg-[#080d17] border border-[#182235] rounded text-slate-300 flex items-start gap-2">
                    <span className="text-cyan-400 font-bold">[{idx + 1}]</span>
                    <span className="font-sans text-xs">{ass}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Projected Threat Detections */}
            <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 space-y-2">
              <h3 className="text-xs font-semibold text-red-300 uppercase tracking-wider">
                Projected High-Priority Alert Triggers
              </h3>
              <ul className="space-y-1.5">
                {simulation.projectedThreatDetections.map((det, idx) => (
                  <li key={idx} className="p-2.5 bg-[#080d17] border border-red-950/60 rounded text-red-300 flex items-start gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 text-red-400 flex-shrink-0 mt-0.5" />
                    <span className="font-sans text-xs font-medium">{det}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};
