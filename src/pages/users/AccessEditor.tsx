import { useEffect, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  X,
  History,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  Lock,
  RotateCcw,
  RefreshCw,
  Loader2,
} from 'lucide-react';
import { apiClient } from '../../services/api/client';
import { User } from '../../types';

interface State {
  role: string;
  status: string;
  grant: string[];
  deny: string[];
  revision: string;
}
interface Policy extends State {
  catalog: string[];
  writePermissions: string[];
  defaults: Record<string, string[]>;
  delegable: string[];
  locked?: string[];
  effective: string[];
  history: {
    id: string;
    actor: string;
    actorName?: string;
    at: string;
    reason: string;
    action?: string;
    before: State;
    after: State;
  }[];
}
const summary = (s: State) =>
  [s.role, s.status, ...(s.grant || []).map((p) => '+' + p), ...(s.deny || []).map((p) => '−' + p)].join(' · ');
const field = 'rounded-md border border-slate-700 bg-slate-950 p-2 text-xs text-slate-200';

export function AccessEditor({ user, close, roles }: { user: User; close: () => void; roles: string[] }) {
  const client = useQueryClient();
  const url = '/users/' + encodeURIComponent(user.id) + '/access';
  const key = ['policy', user.id];
  const { data, isError, refetch } = useQuery({
    queryKey: key,
    queryFn: async () => (await apiClient.get<Policy>(url)).data,
    staleTime: 0,
    gcTime: 0,
  });

  const [draft, setDraft] = useState<State>();
  const [reason, setReason] = useState('');
  const [quickReason, setQuickReason] = useState('One-click operator access update');
  const [restore, setRestore] = useState('');
  const [restorePermission, setRestorePermission] = useState<string | null>(null);
  const [pendingPerm, setPendingPerm] = useState<string | null>(null);
  const [filter, setFilter] = useState('');

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        close();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [close]);

  const state = draft || data;

  const syncPolicySuccess = (fresh: Policy) => {
    client.setQueryData(key, fresh);
    client.invalidateQueries({ queryKey: ['users-list'] });
    client.invalidateQueries({ queryKey: ['audit-logs-list'] });
    setRestore('');
    setRestorePermission(null);
    setDraft(undefined);
    setPendingPerm(null);
  };

  const save = useMutation({
    mutationFn: async () => {
      const { role, status, grant, deny, revision } = state!;
      const common: Record<string, unknown> = { reason: reason.trim(), revision };
      if (restore && restorePermission) {
        common.permission = restorePermission;
      }
      return (
        restore
          ? await apiClient.post<Policy>(url + '/' + restore + '/rollback', common)
          : await apiClient.put<Policy>(url, { role, status, grant, deny, ...common })
      ).data;
    },
    onSuccess: (fresh) => {
      setReason('');
      syncPolicySuccess(fresh);
    },
    onError: () => {
      setPendingPerm(null);
    },
  });

  const quickToggle = useMutation({
    mutationFn: async (payload: {
      permission: string;
      mode: 'grant' | 'revoke' | 'default';
    }) => {
      if (!data) throw new Error('Policy not loaded');
      setPendingPerm(payload.permission);
      const base = draft || data;
      const grant = base.grant.filter((v) => v !== payload.permission);
      const deny = base.deny.filter((v) => v !== payload.permission);
      const inherited = data.defaults[base.role]?.includes(payload.permission);
      if (payload.mode === 'revoke') {
        deny.push(payload.permission);
      } else if (payload.mode === 'grant') {
        if (!inherited) {
          grant.push(payload.permission);
        }
      }
      const effectiveReason =
        reason.trim().length >= 4
          ? reason.trim()
          : quickReason.trim().length >= 4
            ? quickReason.trim()
            : `One-click ${payload.mode} for ${payload.permission}`;
      const res = await apiClient.put<Policy>(url, {
        role: base.role,
        status: base.status,
        grant,
        deny,
        revision: base.revision,
        reason: effectiveReason,
      });
      return res.data;
    },
    onSuccess: (fresh) => {
      syncPolicySuccess(fresh);
    },
    onError: () => {
      setPendingPerm(null);
    },
  });

  const resetDefaults = useMutation({
    mutationFn: async () => {
      if (!data) throw new Error('Policy not loaded');
      const base = draft || data;
      const effectiveReason =
        reason.trim().length >= 4
          ? reason.trim()
          : 'Reset all permissions to role defaults';
      const res = await apiClient.post<Policy>(url + '/reset', {
        revision: base.revision,
        reason: effectiveReason,
      });
      return res.data;
    },
    onSuccess: (fresh) => {
      syncPolicySuccess(fresh);
    },
  });

  const anyPending = save.isPending || quickToggle.isPending || resetDefaults.isPending;
  const activeError = save.error || quickToggle.error || resetDefaults.error;
  const errorDetail = (activeError as any)?.response?.data?.detail;

  const change = (s: State) => {
    setDraft(s);
    setRestore('');
    setRestorePermission(null);
    save.reset();
    quickToggle.reset();
  };

  const root = state?.role === 'SUPER_ADMIN';
  const lockedSet = new Set(data?.locked || []);
  const selected = data?.history.find((h) => h.id === restore);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Access policy"
      className="fixed inset-0 z-50 bg-black/75 flex justify-end text-slate-200"
    >
      <div className="w-full max-w-2xl bg-[#0c1422] flex flex-col shadow-xl border-l border-slate-700 text-sm">
        <header className="p-5 flex justify-between items-center border-b border-slate-800">
          <div>
            <div className="uppercase font-mono text-cyan-400 text-xs tracking-widest flex items-center gap-2">
              <span>Access policy</span>
              {anyPending && <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-300" aria-label="Saving policy" />}
            </div>
            <h2 className="text-xl font-semibold mt-1">{user.name}</h2>
            <p className="text-xs text-slate-400">
              {user.id} · {data?.effective.length ?? '…'} active permissions
            </p>
          </div>
          <button
            disabled={anyPending}
            onClick={close}
            aria-label="Close policy"
            className="p-1.5 rounded hover:bg-slate-800 disabled:opacity-40"
          >
            <X />
          </button>
        </header>

        {!state || !data ? (
          <div className="p-6 space-y-3">
            <p>{isError ? 'Unable to read this policy.' : 'Loading policy…'}</p>
            {isError && (
              <button
                onClick={() => refetch()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-900 text-cyan-300 text-xs"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Retry loading policy
              </button>
            )}
          </div>
        ) : (
          <>
            <section className="overflow-y-auto p-5 space-y-4 flex-1">
              <div className="flex gap-3 flex-wrap items-end">
                <label className="grid gap-1 text-xs flex-1">
                  Role
                  <select
                    className={field}
                    disabled={anyPending}
                    value={state.role}
                    onChange={(e) =>
                      change({
                        ...state,
                        role: e.target.value,
                        grant: [],
                        deny: e.target.value === 'SUPER_ADMIN' ? [] : state.deny,
                      })
                    }
                  >
                    {roles.map((r) => (
                      <option key={r}>{r}</option>
                    ))}
                  </select>
                </label>
                <label className="grid gap-1 text-xs flex-1">
                  Account
                  <select
                    className={field}
                    disabled={anyPending}
                    value={state.status}
                    onChange={(e) => change({ ...state, status: e.target.value })}
                  >
                    <option>ACTIVE</option>
                    <option>SUSPENDED</option>
                    <option>LOCKED</option>
                  </select>
                </label>
                {!root && (
                  <button
                    type="button"
                    disabled={anyPending}
                    onClick={() => resetDefaults.mutate()}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs text-cyan-300 disabled:opacity-40"
                    aria-label="Reset all permissions to role default"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    Reset to Role Default
                  </button>
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] bg-slate-900/70 border border-slate-800 rounded p-2.5 text-slate-300">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="inline-flex items-center gap-1 text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Allowed (click to revoke)
                  </span>
                  <span className="inline-flex items-center gap-1 text-rose-400">
                    <XCircle className="w-3.5 h-3.5" /> Revoked (click to grant)
                  </span>
                  <span className="inline-flex items-center gap-1 text-amber-300">
                    <Lock className="w-3.5 h-3.5" /> Policy locked
                  </span>
                </div>
                <input
                  aria-label="Quick change audit reason"
                  className={field + ' w-64'}
                  value={quickReason}
                  onChange={(e) => setQuickReason(e.target.value)}
                  placeholder="Audit reason for one-click toggle"
                />
              </div>

              <details className="rounded-lg border border-slate-700 p-3" open={!!restore || undefined}>
                <summary className="cursor-pointer text-cyan-300 text-xs">
                  <History className="inline mr-1 w-4 h-4" />
                  Change history &amp; rollback ({data.history.length})
                </summary>
                {data.history.length === 0 && (
                  <p className="mt-2 text-slate-400 text-xs">No changes recorded yet.</p>
                )}
                {data.history.map((h) => {
                  const changedPerms = Array.from(
                    new Set([
                      ...(h.before?.grant || []).filter((x) => !(h.after?.grant || []).includes(x)),
                      ...(h.after?.grant || []).filter((x) => !(h.before?.grant || []).includes(x)),
                      ...(h.before?.deny || []).filter((x) => !(h.after?.deny || []).includes(x)),
                      ...(h.after?.deny || []).filter((x) => !(h.before?.deny || []).includes(x)),
                    ]),
                  );
                  return (
                    <div
                      key={h.id}
                      className="border-t border-slate-700 pt-3 mt-3 text-xs space-y-1 break-words"
                    >
                      <div className="text-slate-400">
                        {new Date(h.at).toLocaleString()} · {h.actorName || h.actor} ({h.action || 'ACCESS_CHANGE'})
                      </div>
                      <p>{h.reason}</p>
                      <p className="text-slate-400">Before · {summary(h.before)}</p>
                      <p>After · {summary(h.after)}</p>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <button
                          disabled={anyPending}
                          className="text-amber-300 underline disabled:opacity-40"
                          onClick={() => {
                            setDraft(undefined);
                            setRestore(h.id);
                            setRestorePermission(null);
                            setReason(`Rollback ${h.id}`);
                            save.reset();
                          }}
                        >
                          Undo this entry
                        </button>
                        {changedPerms.map((permCode) => (
                          <button
                            key={permCode}
                            disabled={anyPending}
                            className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[11px] text-cyan-300 hover:bg-slate-700 disabled:opacity-40"
                            onClick={() => {
                              setDraft(undefined);
                              setRestore(h.id);
                              setRestorePermission(permCode);
                              setReason(`Undo ${permCode} from ${h.id}`);
                              save.reset();
                            }}
                          >
                            Undo {permCode}
                          </button>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </details>

              {root ? (
                <div className="text-amber-200">
                  Super administrators hold all permissions. Select another role to restrict individual
                  permissions.
                </div>
              ) : (
                <>
                  <input
                    className={field + ' w-full'}
                    placeholder="Filter permissions"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  />
                  {data.catalog
                    .filter((p) =>
                      p.toLowerCase().replace(/_/g, ' ').includes(filter.toLowerCase().replace(/_/g, ' ')),
                    )
                    .map((p) => {
                      const inherited = data.defaults[state.role]?.includes(p);
                      const choice = state.deny.includes(p)
                        ? 'Revoke'
                        : state.grant.includes(p)
                          ? 'Grant'
                          : 'Default';
                      const readOnly =
                        ['AUDITOR', 'EMPLOYEE'].includes(state.role) && data.writePermissions.includes(p);
                      const policyLocked =
                        lockedSet.has(p) || readOnly || !data.delegable.includes(p);
                      const enabled =
                        !readOnly &&
                        !lockedSet.has(p) &&
                        state.status === 'ACTIVE' &&
                        (choice === 'Grant' || (choice === 'Default' && inherited));
                      const isRowPending = pendingPerm === p;

                      return (
                        <div key={p} className="flex items-center gap-3 border-b border-slate-800 pb-2">
                          <div className="flex-1">
                            <div className="text-sm capitalize">{p.replace(/_/g, ' ').toLowerCase()}</div>
                            <div className="text-[11px] text-slate-400">
                              Role default {inherited ? 'on' : 'off'}
                              {lockedSet.has(p) ? ' · Restricted by organization policy' : ''}
                            </div>
                          </div>

                          {policyLocked && !enabled ? (
                            <span
                              title="Restricted by organizational policy"
                              aria-label={`${p} locked by organizational policy`}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-amber-700/70 bg-amber-950/40 text-amber-300 text-xs"
                            >
                              <Lock className="w-3.5 h-3.5" />
                              Locked
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={anyPending || policyLocked}
                              aria-pressed={enabled}
                              aria-label={
                                enabled
                                  ? `Allowed: ${p}. Click to revoke ${p}`
                                  : `Revoked: ${p}. Click to grant ${p}`
                              }
                              onClick={() =>
                                quickToggle.mutate({
                                  permission: p,
                                  mode: enabled ? 'revoke' : 'grant',
                                })
                              }
                              className={
                                enabled
                                  ? 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-emerald-700/80 bg-emerald-950/60 hover:bg-rose-950/60 hover:border-rose-700 text-emerald-300 hover:text-rose-200 text-xs font-medium transition-colors disabled:opacity-40'
                                  : 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-rose-700/80 bg-rose-950/60 hover:bg-emerald-950/60 hover:border-emerald-700 text-rose-300 hover:text-emerald-200 text-xs font-medium transition-colors disabled:opacity-40'
                              }
                            >
                              {isRowPending ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : enabled ? (
                                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <XCircle className="w-3.5 h-3.5 text-rose-400" />
                              )}
                              <span>{enabled ? 'Allowed' : 'Revoked'}</span>
                            </button>
                          )}

                          <select
                            aria-label={p}
                            disabled={anyPending}
                            className={field}
                            value={choice}
                            onChange={(e) => {
                              const grant = state.grant.filter((v) => v !== p),
                                deny = state.deny.filter((v) => v !== p);
                              if (e.target.value === 'Grant') grant.push(p);
                              if (e.target.value === 'Revoke') deny.push(p);
                              change({ ...state, grant, deny });
                            }}
                          >
                            <option>Default</option>
                            <option disabled={readOnly || lockedSet.has(p) || !data.delegable.includes(p)}>Grant</option>
                            <option>Revoke</option>
                          </select>
                        </div>
                      );
                    })}
                </>
              )}
            </section>

            <footer className="border-t border-slate-700 p-4 space-y-3">
              {selected && (
                <div className="text-amber-200 text-xs break-words">
                  Restore {restorePermission ? `(${restorePermission} only)` : '(full entry delta)'} ·{' '}
                  {summary(selected.before)}{' '}
                  <button
                    className="underline"
                    onClick={() => {
                      setRestore('');
                      setRestorePermission(null);
                    }}
                  >
                    Cancel
                  </button>
                </div>
              )}
              {(save.isError || quickToggle.isError || resetDefaults.isError) && (
                <div className="text-rose-300 text-xs">
                  {typeof errorDetail === 'string' ? errorDetail : 'Could not apply change.'}{' '}
                  <button
                    className="underline"
                    onClick={() => {
                      setDraft(undefined);
                      setRestore('');
                      setRestorePermission(null);
                      save.reset();
                      quickToggle.reset();
                      resetDefaults.reset();
                      refetch();
                    }}
                  >
                    Reload current policy
                  </button>
                </div>
              )}
              {(save.isSuccess || quickToggle.isSuccess || resetDefaults.isSuccess) && (
                <p role="status" className="text-emerald-300 text-xs">
                  Policy persisted and recorded in the SHA-256 audit ledger.
                </p>
              )}
              <div className="flex gap-2">
                <input
                  aria-label="Reason"
                  maxLength={300}
                  className={field + ' min-w-0 flex-1'}
                  placeholder="Reason or ticket number"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                />
                <button
                  disabled={anyPending || reason.trim().length < 4 || (!draft && !selected)}
                  onClick={() => save.mutate()}
                  className="bg-cyan-300 disabled:opacity-40 text-slate-950 text-xs font-semibold px-4 rounded-md inline-flex items-center"
                >
                  {save.isPending ? <Loader2 className="w-4 h-4 mr-1 animate-spin" /> : <ShieldCheck className="inline w-4 h-4 mr-1" />}
                  {restore ? 'Confirm rollback' : 'Save access'}
                </button>
              </div>
            </footer>
          </>
        )}
      </div>
    </div>
  );
}
