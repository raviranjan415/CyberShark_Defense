import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Bot, RefreshCw, Layers, ShieldCheck, ChevronRight } from 'lucide-react';
import { apiClient } from '../../services/api/client';
import { useAuthStore } from '../../store/authStore';
import { RoutingPolicies } from './RoutingPolicies';
import { AIPerformanceAndProvidersPanel } from '../../components/phase2/AIPerformanceAndProvidersPanel';

type Member = { id: string; at: string; decision: string | null; reason: string | null; evidence?: {verified:number; linked:number; elevatedEvidence:boolean}; routingPolicy?:string; automaticAdvice?:boolean };
type Group = {
  title: string;
  asset: string;
  severity: string;
  source: string;
  technique: string;
  members: Member[];
  score: number | null;
  priority: string;
  pending: number;
  latest: string;
  routingReasons?: string[];
  verifiedEvidence?: number;
  linkedEvidence?: number;
};
type Queue = {
  scanned: number;
  grouped: number;
  duplicates: number;
  deferredGroups: number;
  groups: Group[];
  truncated: boolean;
  tp: number;
  fp: number;
  uncertain: number;
  training: Record<string, number>;
  scored: number;
  provider: string;
  model: string;
  reviewedPrecision: number | null;
};
type Advice = {
  label: string;
  mode: string;
  rationale: string;
  verifiedEventIds: string[];
  citations: string[];
  models: string[];
  missing: string[];
  promptVersion: string;
  uncertainty: string;
};
const box = 'rounded-xl border border-slate-800 bg-[#0c1422]';
const select = 'rounded-md bg-slate-950 border border-slate-700 px-3 py-2 text-xs';
const button =
  'rounded-md text-slate-950 font-semibold text-xs bg-cyan-300 px-3 py-2 disabled:opacity-40 hover:bg-cyan-200';
function Inspect({ member, group }: { member: Member; group: Group }) {
  const [reason, setReason] = useState('');
  const [decision, setDecision] = useState(member.decision || 'UNCERTAIN');
  const client = useQueryClient();
  const { hasPermission } = useAuthStore();
  const url = '/ai/triage/' + encodeURIComponent(member.id);
  const analysis = useMutation({
    mutationFn: async () => (await apiClient.post<Advice>(url + '/explain', {}, { timeout: 30000 })).data,
  });
  const save = useMutation({
    mutationFn: () => apiClient.put(url + '/review', { decision, reason: reason.trim() }),
    onSuccess: () => {
      setReason('');
      client.invalidateQueries({ queryKey: ['triage'] });
    },
  });
  const auto = useQuery({
    queryKey: ['automatic-advice',member.id],
    queryFn: async () => (await apiClient.get<{available:boolean;createdAt?:string;advice?:Advice}>(url+'/automatic-advice')).data,
    enabled: !!member.automaticAdvice && hasPermission('VIEW_EVENTS'),
    refetchInterval:60000,
  });
  const data = analysis.data || auto.data?.advice;
  return (
    <div className="space-y-4 break-words">
      <div>
        <p className="text-cyan-300 font-mono text-xs">{member.id}</p>
        <h2 className="text-lg mt-2 font-semibold">{group.title}</h2>
        <p className="text-slate-400 mt-1">
          {group.asset} · {group.source} · {group.technique || 'No technique mapped'}
        </p>
        <p className="text-xs text-slate-400">{new Date(member.at).toLocaleString()}</p>
        {member.evidence && <p className="text-xs text-slate-300">Automatic evidence check · {member.evidence.verified}/{member.evidence.linked} linked events verified{member.evidence.elevatedEvidence ? ' · Elevated evidence risk' : ''}</p>}
        {!!group.routingReasons?.length && <p className="text-xs text-amber-300">Routing policy · {group.routingReasons.join('; ')}</p>}
      </div>
      <div className="rounded-lg bg-slate-950/60 border border-slate-800 p-4 space-y-3">
        <div className="flex items-center gap-2">
          <Bot size={18} className="text-cyan-300" />
          Evidence review
        </div>
        <p className="text-xs text-slate-400">
          The model can suggest a label. Only an analyst records the disposition.
        </p>
        {hasPermission('VIEW_EVENTS') && (
          <button className={button} disabled={analysis.isPending} onClick={() => analysis.mutate()}>
            {analysis.isPending ? 'Checking events…' : 'Analyze evidence'}
          </button>
        )}
        {analysis.isError && <p className="text-amber-300">Unable to analyze. Review the original alert.</p>}
        {data && (
          <div role="status" className="space-y-2 text-xs leading-relaxed">
            {!analysis.data && auto.data?.createdAt && <p className="text-xs text-cyan-300">Background advisory · {new Date(auto.data.createdAt).toLocaleString()}</p>}
            <p className="text-amber-300 font-mono">
              {data.label} · {data.mode} · {data.uncertainty} uncertainty
            </p>
            <p>{data.rationale}</p>
            {data.missing.length > 0 && <p className="text-slate-400">{data.missing.join(' · ')}</p>}
            <p>Verified events · {data.verifiedEventIds.join(', ') || 'None'}</p>
            {data.citations.length > 0 && <p>Cited · {data.citations.join(', ')}</p>}
            <p className="text-slate-400">{[data.promptVersion, ...data.models].join(' · ')}</p>
          </div>
        )}
      </div>
      {member.decision && (
        <p className="text-xs text-slate-300">
          Last review · {member.decision}
          <br />
          {member.reason}
        </p>
      )}
      {hasPermission('REVIEW_ALERTS') && (
        <div className="space-y-3">
          <h3 className="flex gap-2 items-center">
            <ShieldCheck size={17} className="text-emerald-300" />
            Analyst decision
          </h3>
          <select
            aria-label="Decision"
            className={select + ' w-full'}
            value={decision}
            onChange={(e) => {
              setDecision(e.target.value);
              save.reset();
            }}
          >
            <option value="UNCERTAIN">Needs more evidence</option>
            <option value="TRUE_POSITIVE">True positive</option>
            <option value="FALSE_POSITIVE">False positive</option>
          </select>
          <textarea
            value={reason}
            maxLength={300}
            onChange={(e) => {
              setReason(e.target.value);
              save.reset();
            }}
            placeholder="What evidence supports this decision?"
            className={select + ' w-full h-20'}
          />
          <button
            className={button}
            disabled={reason.trim().length < 4 || save.isPending}
            onClick={() => save.mutate()}
          >
            Record review
          </button>
          <p className="text-xs text-slate-400">
            Applies only to the selected alert. No automatic closure or containment.
          </p>
          {save.isSuccess && <p className="text-emerald-300">Review recorded.</p>}
          {save.isError && <p className="text-rose-300">Review failed. Check access and retry.</p>}
        </div>
      )}
    </div>
  );
}
export default function TriagePage() {
  const [hours, setHours] = useState(24);
  const [chosen, setChosen] = useState('');
  const [filter, setFilter] = useState('');
  const { hasPermission } = useAuthStore();
  const [queueView, setQueueView] = useState("all");
  const {
    data: q,
    isError,
    refetch,
    isFetching,
  } = useQuery({
    queryKey: ['triage', hours],
    queryFn: async () => (await apiClient.get<Queue>('/ai/triage', { params: { hours, limit: 500 } })).data,
    refetchInterval: 60000,
  });
  const rows =
    q?.groups.filter((g) =>
      (queueView === 'all' || (queueView === 'deferred' ? g.priority === 'Deferred review' : g.priority !== 'Deferred review')) && [g.title, g.asset, g.source, g.severity, g.technique, ...g.members.map((m) => m.id)]
        .join(' ')
        .toLowerCase()
        .includes(filter.toLowerCase()),
    ) || [];
  const group = rows.find((g) => g.members.some((m) => m.id === chosen)) || rows[0];
  const member = group?.members.find((m) => m.id === chosen) || group?.members[0];
  return (
    <div className="space-y-5 max-w-[1600px] mx-auto text-sm">
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">AI Triage</h1>
          <p className="text-slate-400 text-xs mt-1">
            Open and investigating alerts · 15-minute UTC groups · Evidence risk and severity priority
          </p>
        </div>
        <select
          aria-label="Time range"
          className={select}
          value={hours}
          onChange={(e) => setHours(+e.target.value)}
        >
          {[1, 6, 24, 72, 168].map((h) => (
            <option value={h} key={h}>
              Last {h} hours
            </option>
          ))}
        </select>
        <button aria-label="Refresh" className={select} onClick={() => refetch()}>
          <RefreshCw size={16} className={isFetching ? 'animate-spin' : ''} />
        </button>
      </div>
      {isError ? (
        <div className="text-amber-300">Unable to load the triage queue. Check your access and refresh.</div>
      ) : !q ? (
        <p>Loading alerts…</p>
      ) : (
        <>
          <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
            {[
              ['Alerts in view', q.scanned],
              ['Review groups', q.grouped],
              ['Repeated alerts', q.duplicates],
              ['Deferred groups', q.deferredGroups ?? 0],
              [
                'Reviewed precision',
                q.reviewedPrecision === null ? '—' : (q.reviewedPrecision * 100).toFixed(1) + '%',
              ],
            ].map(([name, val]) => (
              <div key={name} className={box + ' p-4'}>
                <p className="text-slate-400 text-xs">{name}</p>
                <p className="text-2xl mt-1 font-semibold tabular-nums">{val}</p>
              </div>
            ))}
          </div>
          <div className="text-xs text-slate-400 space-y-1">
            <p>
              In view · {q.tp} true positives · {q.fp} false positives · {q.uncertain} uncertain. Precision
              uses decided alerts only.
            </p>
            <p>
              Tenant training sample · {q.training.TRUE_POSITIVE || 0} positive /{' '}
              {q.training.FALSE_POSITIVE || 0} false alarms ·{' '}
              {q.scored
                ? q.scored + ' ranked by local ML (uncalibrated)'
                : 'Ranking needs 10 of each label and unreviewed alerts'}{' '}
              · LLM {q.provider} {q.model}
            </p>
            {q.truncated && (
              <p className="text-amber-300">
                Only the latest 500 alerts are shown. Narrow the time range to review a smaller window.
              </p>
            )}
          </div>
          {hasPermission('MANAGE_RULES') && <RoutingPolicies selected={group} canApprove={hasPermission('APPROVE_RULES')} />}
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(320px,1fr)] items-start">
            <section className={box + ' overflow-hidden'}>
              <header className="p-4 flex items-center gap-2 border-b border-slate-800">
                <Layers size={16} className="text-cyan-300" />
                <span className="flex-1 font-semibold">Queue</span>
                <select aria-label="Queue view" className={select} value={queueView} onChange={e=>setQueueView(e.target.value)}>
                  <option value="all">All</option><option value="active">Priority</option><option value="deferred">Deferred</option>
                </select>
                <input
                  className={select + ' min-w-0 w-1/2'}
                  placeholder="Filter by host, alert or source"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </header>
              <div className="max-h-[65vh] overflow-auto">
                {!rows.length && (
                  <p className="p-8 text-slate-400">
                    {filter ? 'No matching groups.' : 'No active alerts in this time window.'}
                  </p>
                )}
                {rows.map((g) => (
                  <button
                    key={g.members[0].id}
                    onClick={() => setChosen(g.members[0].id)}
                    className={
                      'flex items-center gap-3 text-left p-4 border-b border-slate-800 w-full hover:bg-slate-800 ' +
                      (group === g ? 'bg-cyan-950/40 border-l-2 border-l-cyan-400' : '')
                    }
                  >
                    <div className="flex-1 min-w-0">
                      <p
                        className={
                          'text-[11px] uppercase font-mono ' +
                          (g.priority === 'Immediate review' ? 'text-rose-300' : 'text-cyan-300')
                        }
                      >
                        {g.severity} · {g.priority}
                        {g.score !== null ? ' · ML ' + g.score.toFixed(2) : ''}
                      </p>
                      <p className="font-medium my-1 break-words">{g.title}</p>
                      <p className="text-xs text-slate-400 truncate">
                        {g.asset} · {g.source} · {new Date(g.latest).toLocaleTimeString()}
                      </p>
                    </div>
                    <div className="text-right text-xs">
                      <p>{g.members.length} alerts</p>
                      <p className="text-slate-400">{g.pending} pending</p>
                    </div>
                    <ChevronRight size={16} />
                  </button>
                ))}
              </div>
            </section>
            {member && group && (
              <aside className={box + ' p-5 space-y-4 min-w-0'}>
                {group.members.length > 1 && (
                  <select
                    aria-label="Group member"
                    className={select + ' w-full'}
                    value={member.id}
                    onChange={(e) => setChosen(e.target.value)}
                  >
                    {group.members.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.id} · {m.decision || 'Pending'}
                      </option>
                    ))}
                  </select>
                )}
                <Inspect key={member.id} member={member} group={group} />
              </aside>
            )}
          </div>
          <AIPerformanceAndProvidersPanel canManageSettings={hasPermission('MANAGE_SETTINGS')} />
        </>
      )}
    </div>
  );
}
