import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { soarApi } from '../../services/api/soar';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import { Cog, RefreshCw, ShieldCheck } from 'lucide-react';
import { cn } from '../../utils/cn';

export const AutomationPage: React.FC = () => {
  const {
    data: policies,
    isLoading: loadingPolicies,
    isError: policiesError,
    error: policiesErrorObj,
    refetch: refetchPolicies,
  } = useQuery({
    queryKey: ['automation-policies'],
    queryFn: soarApi.getPolicies,
    retry: false,
  });

  const { data: playbooks, isLoading: loadingPlaybooks, refetch: refetchPlaybooks } = useQuery({
    queryKey: ['automation-playbooks'],
    queryFn: soarApi.getPlaybooks,
    retry: false,
  });

  const isLoading = loadingPolicies || loadingPlaybooks;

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
              Live SOAR containment guardrails, policy enforcement matrices, and bound response playbooks.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => {
              refetchPolicies();
              refetchPlaybooks();
            }}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Sync Policies
          </Button>
          <Link
            to="/playbooks"
            className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Active Playbooks ({playbooks?.length ?? 0})</span>
          </Link>
        </div>
      </div>

      {policiesError && (
        <div className="p-3 bg-red-950/60 border border-red-800 rounded-lg font-mono text-xs text-red-200 flex items-center justify-between gap-3">
          <span>
            <strong>Failed to Load Automation Policies:</strong>{' '}
            {String((policiesErrorObj as any)?.response?.data?.detail || (policiesErrorObj as any)?.message || 'API error')}
          </span>
          <Button variant="secondary" size="xs" onClick={() => refetchPolicies()}>
            Retry
          </Button>
        </div>
      )}

      {/* Rules Table */}
      <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
        {isLoading ? (
          <LoadingSpinner size="lg" text="Loading SOAR automation policies..." />
        ) : (policies || []).length === 0 ? (
          <EmptyState
            title="No Automation Policies Configured"
            description="No SOAR containment policies were returned by the backend gateway."
            action={
              <Button variant="secondary" size="xs" onClick={() => refetchPolicies()}>
                Retry
              </Button>
            }
          />
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Policy Code</th>
                <th className="py-2.5 px-3">Policy Name & Scope</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Allowed Actions</th>
                <th className="py-2.5 px-3">Governance Gate</th>
                <th className="py-2.5 px-3 text-right">Playbooks</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]">
              {(policies || []).map((pol) => (
                <tr key={pol.id} className="soc-table-row">
                  <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap">
                    {pol.code || pol.id}
                  </td>
                  <td className="py-2.5 px-3 text-slate-100 font-sans">
                    <div className="font-medium">{pol.name}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{pol.description}</div>
                  </td>
                  <td className="py-2.5 px-3 text-amber-300 whitespace-nowrap">{pol.category}</td>
                  <td className="py-2.5 px-3 text-slate-300 text-[11px]">
                    {(pol.allowedActions || []).join(', ') || 'Supervised Only'}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span
                      className={cn(
                        'text-[10px] px-2 py-0.5 border rounded font-semibold',
                        pol.strictness === 'STRICT_BLOCK'
                          ? 'bg-red-950/60 text-red-300 border-red-800/80'
                          : pol.strictness === 'REQUIRE_L3_APPROVAL'
                          ? 'bg-amber-950/60 text-amber-300 border-amber-800/80'
                          : 'bg-emerald-950/60 text-emerald-300 border-emerald-800/80'
                      )}
                    >
                      {pol.strictness}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <Link to="/ai-soar" className="text-cyan-400 hover:underline">
                      Review Gate →
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
