import React, { useState } from 'react';
import { Button } from '../../components/ui/Button';
import { Cog, CheckCircle2, PlayCircle, ShieldCheck, Plus, ExternalLink } from 'lucide-react';
import { Link } from 'react-router-dom';

export const AutomationPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'rules' | 'history'>('rules');

  const automationRules = [
    {
      id: 'AUTO-001',
      name: 'Dynamic Perimeter IP Drop on C2 Beaconing',
      trigger: 'Alert: C2 Beacon detected with Trust Score > 90%',
      playbookId: 'PB-002',
      status: 'ACTIVE',
      executionsCount: 342,
      lastTriggered: '10:16:42 UTC',
    },
    {
      id: 'AUTO-002',
      name: 'Immediate Kerberos Session Revocation on Impossible Travel',
      trigger: 'Alert: User velocity > 800 km/h with anomalous ASN',
      playbookId: 'PB-001',
      status: 'ACTIVE',
      executionsCount: 128,
      lastTriggered: '06:10:15 UTC',
    },
    {
      id: 'AUTO-003',
      name: 'Automated Quarantine on Forensic Evidence Tamper Detection',
      trigger: 'Alert: EvidenceItem SHA-256 mismatch or signature collision',
      playbookId: 'PB-004',
      status: 'ACTIVE',
      executionsCount: 7,
      lastTriggered: 'Yesterday',
    },
  ];

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <Cog className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
              SECURITY AUTOMATION & TRIGGER POLICIES
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Continuous SOAR event dispatchers, webhook automation, and threat response triggers.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="primary" size="xs" leftIcon={<Plus className="w-3.5 h-3.5" />}>
            New Automation Rule
          </Button>
        </div>
      </div>

      {/* Rules Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        <table className="w-full text-left font-mono text-xs border-collapse">
          <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
            <tr>
              <th className="py-2.5 px-3">Rule ID</th>
              <th className="py-2.5 px-3">Rule Name</th>
              <th className="py-2.5 px-3">Trigger Condition</th>
              <th className="py-2.5 px-3">Associated Playbook</th>
              <th className="py-2.5 px-3">Executions</th>
              <th className="py-2.5 px-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#182235]">
            {automationRules.map((rule) => (
              <tr key={rule.id} className="soc-table-row">
                <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">{rule.id}</td>
                <td className="py-2.5 px-3 text-slate-100 font-sans font-medium whitespace-nowrap">{rule.name}</td>
                <td className="py-2.5 px-3 text-amber-300 font-mono text-[11px]">{rule.trigger}</td>
                <td className="py-2.5 px-3 whitespace-nowrap">
                  <Link to="/playbooks" className="text-cyan-400 hover:underline">
                    {rule.playbookId}
                  </Link>
                </td>
                <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{rule.executionsCount}</td>
                <td className="py-2.5 px-3 whitespace-nowrap">
                  <span className="text-[10px] px-2 py-0.5 bg-emerald-950/60 text-emerald-300 border border-emerald-800/80 rounded font-semibold">
                    {rule.status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
