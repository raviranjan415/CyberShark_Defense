import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { X, History, ShieldCheck } from 'lucide-react';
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
  effective: string[];
  history: { id: string; actor: string; at: string; reason: string; before: State; after: State }[];
}
const summary = (s: State) =>
  [s.role, s.status, ...s.grant.map((p) => '+' + p), ...s.deny.map((p) => '−' + p)].join(' · ');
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
  const [restore, setRestore] = useState('');
  const [filter, setFilter] = useState('');
  const state = draft || data;
  const save = useMutation({
    mutationFn: async () => {
      const { role, status, grant, deny, revision } = state!;
      const common = { reason: reason.trim(), revision };
      return (
        restore
          ? await apiClient.post<Policy>(url + '/' + restore + '/rollback', common)
          : await apiClient.put<Policy>(url, { role, status, grant, deny, ...common })
      ).data;
    },
    onSuccess: (fresh) => {
      client.setQueryData(key, fresh);
      client.invalidateQueries({ queryKey: ['users-list'] });
      setReason('');
      setRestore('');
      setDraft(undefined);
    },
  });
  const error = (save.error as any)?.response?.data?.detail;
  const change = (s: State) => {
    setDraft(s);
    setRestore('');
    save.reset();
  };
  const root = state?.role === 'SUPER_ADMIN';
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
            <div className="uppercase font-mono text-cyan-400 text-xs tracking-widest">Access policy</div>
            <h2 className="text-xl font-semibold mt-1">{user.name}</h2>
            <p className="text-xs text-slate-400">
              {user.id} · {data?.effective.length ?? '…'} active permissions
            </p>
          </div>
          <button disabled={save.isPending} onClick={close} aria-label="Close policy">
            <X />
          </button>
        </header>
        {!state || !data ? (
          <p className="p-6">{isError ? 'Unable to read this policy.' : 'Loading policy…'}</p>
        ) : (
          <>
            <section className="overflow-y-auto p-5 space-y-4 flex-1">
              <div className="flex gap-3 flex-wrap">
                <label className="grid gap-1 text-xs flex-1">
                  Role
                  <select
                    className={field}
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
                    value={state.status}
                    onChange={(e) => change({ ...state, status: e.target.value })}
                  >
                    <option>ACTIVE</option>
                    <option>SUSPENDED</option>
                    <option>LOCKED</option>
                  </select>
                </label>
              </div>
              <p className="text-xs text-slate-400">
                Changing role removes extra grants. Explicit revocations remain unless promoted to Super
                Admin. Suspension ends all sessions.
              </p>
              <details className="rounded-lg border border-slate-700 p-3" open={!!restore || undefined}>
                <summary className="cursor-pointer text-cyan-300 text-xs">
                  <History className="inline mr-1 w-4 h-4" />
                  Change history &amp; rollback ({data.history.length})
                </summary>
                {data.history.length === 0 && (
                  <p className="mt-2 text-slate-400 text-xs">No changes recorded yet.</p>
                )}
                {data.history.map((h) => (
                  <div
                    key={h.id}
                    className="border-t border-slate-700 pt-3 mt-3 text-xs space-y-1 break-words"
                  >
                    <div className="text-slate-400">
                      {new Date(h.at).toLocaleString()} · {h.actor}
                    </div>
                    <p>{h.reason}</p>
                    <p className="text-slate-400">Before · {summary(h.before)}</p>
                    <p>After · {summary(h.after)}</p>
                    <button
                      className="text-amber-300"
                      onClick={() => {
                        setDraft(undefined);
                        setRestore(h.id);
                        setReason('');
                        save.reset();
                      }}
                    >
                      Restore previous access
                    </button>
                  </div>
                ))}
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
                      const enabled =
                        !readOnly &&
                        state.status === 'ACTIVE' &&
                        (choice === 'Grant' || (choice === 'Default' && inherited));
                      return (
                        <div key={p} className="flex items-center gap-3 border-b border-slate-800 pb-2">
                          <div className="flex-1">
                            <div className="text-sm capitalize">{p.replace(/_/g, ' ').toLowerCase()}</div>
                            <div className="text-[11px] text-slate-400">
                              Role default {inherited ? 'on' : 'off'}
                            </div>
                          </div>
                          <span className={enabled ? 'text-emerald-300 text-xs' : 'text-slate-500 text-xs'}>
                            {enabled ? 'Allowed' : 'Blocked'}
                          </span>
                          <select
                            aria-label={p}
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
                            <option disabled={readOnly || !data.delegable.includes(p)}>Grant</option>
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
                  Restore · {summary(selected.before)}{' '}
                  <button className="underline" onClick={() => setRestore('')}>
                    Cancel
                  </button>
                </div>
              )}
              {save.isError && (
                <div className="text-rose-300 text-xs">
                  {typeof error === 'string' ? error : 'Could not apply change.'}{' '}
                  <button
                    className="underline"
                    onClick={() => {
                      setDraft(undefined);
                      setRestore('');
                      save.reset();
                      refetch();
                    }}
                  >
                    Reload current policy
                  </button>
                </div>
              )}
              {save.isSuccess && (
                <p role="status" className="text-emerald-300 text-xs">
                  Policy saved and recorded in the audit trail.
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
                  disabled={save.isPending || reason.trim().length < 4 || (!draft && !selected)}
                  onClick={() => save.mutate()}
                  className="bg-cyan-300 disabled:opacity-40 text-slate-950 text-xs font-semibold px-4 rounded-md"
                >
                  <ShieldCheck className="inline w-4 h-4 mr-1" />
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
