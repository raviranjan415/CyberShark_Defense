import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '../../services/api/client';

type Selected = { source: string; title: string; asset: string; severity: string };
type Policy = { id: string; source: string; title: string; host: string; severity: string; expiresAt: string; enabled: boolean; reason: string };
const input = 'bg-slate-950 border border-slate-700 rounded-md p-2 w-full text-sm text-white';
const button = 'rounded-md border border-cyan-800 bg-cyan-950/50 hover:bg-cyan-900/50 px-3 py-2 text-cyan-200 disabled:opacity-40';

export function RoutingPolicies({ selected, canApprove }: { selected?: Selected; canApprove: boolean }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({ source: '', title: '', host: '', severity: 'low', reason: '', days: 7 });
  const [preview, setPreview] = useState<{ matched: number; scanned: number; truncated: boolean } | null>(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [disableReason, setDisableReason] = useState('');
  const q = useQuery({ queryKey: ['triage-routing'], queryFn: async () => (await apiClient.get<Policy[]>('/ai/triage/filters')).data });
  const update = (key: keyof typeof form, value: string | number) => {
    setForm(old => ({ ...old, [key]: value })); setPreview(null); setMessage('');
  };
  const valid = Boolean(form.source.trim() && form.title.trim() && form.host.trim() && form.reason.trim().length >= 8 && form.days >= 1 && form.days <= 30);
  const submit = async (activate: boolean) => {
    setBusy(true); setMessage('');
    try {
      const res = await apiClient.post(activate ? '/ai/triage/filters' : '/ai/triage/filters/preview', form);
      if (activate) {
        setMessage('Routing policy enabled. Original alerts remain available.');
        setPreview(null); await qc.invalidateQueries({ queryKey: ['triage-routing'] });
        await qc.invalidateQueries({ queryKey: ['triage'] });
      } else setPreview(res.data);
    } catch (e: any) { setMessage(typeof e?.response?.data?.detail === 'string' ? e.response.data.detail : 'Request failed. Check inputs and access.'); }
    finally { setBusy(false); }
  };
  return <details className="rounded-xl bg-slate-900/60 border border-slate-800 p-4">
    <summary className="cursor-pointer font-semibold">Alert routing policies</summary>
    <div className="mt-4 space-y-4">
      <p className="text-xs text-slate-400">Exact host, source and title. Only low/info open alerts with complete, non-elevated evidence can be deferred. Deferred alerts stay in the queue.</p>
      {selected && ['low','info'].includes(selected.severity) && <button className={button} onClick={() => {
        setForm({ source: selected.source, title: selected.title, host: selected.asset, severity: selected.severity, reason: '', days: 7 });
        setPreview(null); setMessage('');
      }}>Use selected alert</button>}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <label>Host<input className={input} value={form.host} onChange={e => update('host',e.target.value)} maxLength={128}/></label>
        <label>Source<input className={input} value={form.source} onChange={e => update('source',e.target.value)} maxLength={64}/></label>
        <label>Alert title<input className={input} value={form.title} onChange={e => update('title',e.target.value)} maxLength={256}/></label>
        <label>Severity<select className={input} value={form.severity} onChange={e=>update('severity',e.target.value)}><option value="low">Low</option><option value="info">Info</option></select></label>
        <label>Expires after days<input className={input} type="number" min={1} max={30} value={form.days} onChange={e=>update('days',+e.target.value)}/></label>
        <label>Justification<input className={input} value={form.reason} maxLength={300} onChange={e=>update('reason',e.target.value)}/></label>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <button className={button} disabled={!valid || busy} onClick={()=>submit(false)}>Preview impact</button>
        {canApprove && <button className={button} disabled={!preview || !valid || busy} onClick={()=>submit(true)}>Activate policy</button>}
        {preview && <span className="text-slate-300">{preview.matched} eligible of {preview.scanned} matching candidates in 7 days{preview.truncated ? ' (sample limited)' : ''}</span>}
      </div>
      <p role="status" className="text-amber-300">{message}</p>
      <div className="border-t border-slate-800 pt-3 space-y-2">
        <h3 className="font-medium">Policy history</h3>
        {canApprove && <input className={input} placeholder="Reason for disabling a policy" value={disableReason} onChange={e=>setDisableReason(e.target.value)} />}
        {q.isError && <p>Unable to load policies.</p>}
        {!q.data?.length && !q.isLoading && <p className="text-slate-400">No policies configured.</p>}
        {q.data?.map(p => <div key={p.id} className="border border-slate-800 rounded-md p-3 flex flex-wrap justify-between gap-2">
          <div><p>{p.title} · {p.host}</p><p className="text-xs text-slate-400">{p.source} · {p.severity} · {p.reason}</p><p className="text-xs text-slate-400">{!p.enabled ? 'Disabled' : new Date(p.expiresAt) <= new Date() ? 'Expired' : 'Active'} · expires {new Date(p.expiresAt).toLocaleString()}</p></div>
          {p.enabled && canApprove && <button className={button} disabled={busy || disableReason.trim().length < 4} onClick={async()=>{
            setBusy(true); try {
              await apiClient.post('/ai/triage/filters/'+p.id+'/disable',{reason:disableReason});
              setDisableReason(''); await qc.invalidateQueries({queryKey:['triage-routing']}); await qc.invalidateQueries({queryKey:['triage']});
              setMessage('Policy disabled.');
            } catch { setMessage('Could not disable policy.'); } finally {setBusy(false);}
          }}>Disable</button>}
        </div>)}
      </div>
    </div>
  </details>
}
