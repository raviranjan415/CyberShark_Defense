import { useEffect, useState } from 'react';
import { apiClient } from '../../services/api/client';

type Source = {
  id: string;
  source: string;
  state: string;
  received: number;
  kind: string;
  expectedMinutes: number;
  lastReceived: string | null;
  latestOrigin: string | null;
  alertId: string | null;
};
type Device = {
  id: string;
  hostname: string;
  sources: Source[];
  logState: string;
  paused: boolean;
  pending: number;
  blocked: number;
};
type Fleet = { devices: Device[]; asOf: string };
const field = 'border border-slate-700 bg-[#0b1323] rounded px-2 py-2 text-slate-100 min-w-0';
const action = 'rounded border border-cyan-800 px-3 py-2 text-cyan-200 hover:bg-cyan-950 disabled:opacity-50';
const local = (time: string | null) => (time ? new Date(time).toLocaleString() : 'Never');
const gap = (s: Source) => ['SILENT', 'DELAYED'].includes(s.state);

export default function CollectionHealth() {
  const [fleet, setFleet] = useState<Fleet>();
  const [failed, setFailed] = useState(false);
  const [selected, select] = useState('');
  const [edit, setEdit] = useState<'source' | 'retry' | ''>('');
  const [source, setSource] = useState('');
  const [minutes, setMinutes] = useState('30');
  const [reason, setReason] = useState('');
  const [message, show] = useState('');
  const [busy, setBusy] = useState(false);
  const [revision, refresh] = useState(0);

  useEffect(() => {
    let active = true;
    let timer: number;
    async function read() {
      try {
        const { data } = await apiClient.get<Fleet>('/collection-health');
        if (active) {
          setFleet(data);
          select(
            (id) =>
              id ||
              data.devices.find((d) => !d.paused && (d.logState === 'GAP' || d.blocked))?.id ||
              data.devices.find((d) => !d.paused)?.id ||
              data.devices[0]?.id ||
              '',
          );
          setFailed(false);
        }
      } catch {
        if (active) {
          setFailed(true);
          setFleet(undefined);
        }
      } finally {
        if (active) timer = window.setTimeout(read, 15000);
      }
    }
    read();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [revision]);

  const nodes = fleet?.devices || [];
  const current = nodes.find((d) => d.id === selected);
  const active = nodes.filter((d) => !d.paused);
  const gaps = active.flatMap((d) => d.sources.filter(gap)).length;
  const blocked = nodes.reduce((n, d) => n + d.blocked, 0);
  const pending = nodes.reduce((n, d) => n + d.pending, 0);
  function open(s?: Source) {
    setSource(s?.source || '');
    setMinutes(String(s?.expectedMinutes || 30));
    setReason('');
    setEdit('source');
    show('');
  }
  async function save(disable = false) {
    if (!current || busy) return;
    setBusy(true);
    show('');
    try {
      const path = '/collection-health/' + current.id;
      if (edit === 'retry') {
        const res = await apiClient.post(path + '/retry', { reason });
        show(res.data.requeued + ' evaluations queued.');
      } else {
        await apiClient.put(path + '/expectation', {
          source,
          minutes: disable ? 0 : Number(minutes),
          reason,
        });
        show(disable ? 'Monitoring disabled.' : 'Monitor saved.');
      }
      setEdit('');
      refresh((r) => r + 1);
    } catch (e: any) {
      const detail = e?.response?.data?.detail;
      show(typeof detail === 'string' ? detail : 'Change failed. Check the source, interval and access.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="rounded-lg border border-slate-800 bg-[#0c1422] p-4 space-y-3">
      <div className="flex justify-between items-center flex-wrap gap-2">
        <h2 className="text-sm font-semibold text-white">Log coverage</h2>
        <button className="text-cyan-300" onClick={() => refresh((r) => r + 1)}>
          Refresh coverage
        </button>
      </div>
      {failed && (
        <p role="alert" className="text-amber-300">
          Coverage unavailable. Verify your access and receiver.
        </p>
      )}
      {!fleet && !failed && <p>Checking deliveries…</p>}
      {fleet && (
        <>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-slate-300">
            <span className={gaps ? 'text-amber-300' : ''}>{gaps} missing or delayed sources</span>
            <span>{active.filter((d) => d.logState === 'NO_LOGS').length} devices without logs</span>
            <span>{active.filter((d) => d.logState === 'UNMONITORED').length} without monitors</span>
            <span>{pending} evaluations pending</span>
            <span className={blocked ? 'text-rose-300' : ''}>{blocked} blocked</span>
            <span className="text-slate-400">Checked {local(fleet.asOf)}</span>
          </div>
          {!nodes.length && <p>Enroll a forwarder to track confirmed log arrivals.</p>}
          {nodes.length > 0 && (
            <div className="flex gap-2 flex-wrap items-center">
              <select
                aria-label="Coverage device"
                className={field + ' max-w-full'}
                value={selected}
                disabled={busy}
                onChange={(e) => {
                  select(e.target.value);
                  setEdit('');
                  show('');
                }}
              >
                {nodes.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname} · {d.id} · {d.logState}
                    {d.blocked ? ' · ' + d.blocked + ' blocked' : ''}
                  </option>
                ))}
              </select>
              {current && !current.paused && (
                <button className={action} disabled={busy} onClick={() => open()}>
                  Add expected source
                </button>
              )}
              {!!current?.blocked && (
                <button
                  className={action}
                  disabled={busy}
                  onClick={() => {
                    setReason('');
                    setEdit('retry');
                    show('');
                  }}
                >
                  Retry blocked ({current.blocked})
                </button>
              )}
            </div>
          )}
          {current && (
            <>
              <p className="text-slate-400">
                Only confirmed protocol v2 logs count toward coverage. Snapshots and heartbeats are tracked
                separately. Observed sources have no silence alarm.
              </p>
              {current.logState === 'NO_LOGS' && (
                <p className="text-amber-300">No confirmed log arrivals for this device.</p>
              )}
              {!!current.sources.length && (
                <div className="max-h-64 overflow-auto">
                  <table className="w-full text-left whitespace-nowrap">
                    <thead className="text-slate-400 sticky top-0 bg-[#0c1422]">
                      <tr>
                        {['Source', 'State', 'Records', 'Last arrival', 'Latest event', 'Window', ''].map(
                          (h) => (
                            <th key={h} className="pr-4 py-2">
                              {h}
                            </th>
                          ),
                        )}
                      </tr>
                    </thead>
                    <tbody>
                      {current.sources.map((s) => (
                        <tr key={s.id} className="border-t border-slate-800">
                          <td className="py-2 pr-4 max-w-xs whitespace-normal break-all">{s.source}</td>
                          <td
                            className={
                              'pr-4 ' +
                              (current.paused
                                ? ''
                                : gap(s)
                                  ? 'text-amber-300'
                                  : s.state === 'HEALTHY'
                                    ? 'text-emerald-300'
                                    : 'text-slate-400')
                            }
                          >
                            {current.paused ? 'PAUSED' : s.state}
                          </td>
                          <td className="pr-4">{s.received}</td>
                          <td className="pr-4">{local(s.lastReceived)}</td>
                          <td className="pr-4">{local(s.latestOrigin)}</td>
                          <td className="pr-4">{s.expectedMinutes ? s.expectedMinutes + ' min' : '—'}</td>
                          <td>
                            {s.kind === 'log' && s.source !== 'Other log sources' && !current.paused && (
                              <button disabled={busy} className="text-cyan-300 py-2" onClick={() => open(s)}>
                                {s.expectedMinutes ? 'Edit monitor' : 'Monitor'}
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {edit && (
                <form
                  className="flex flex-wrap gap-3 items-end border-t border-slate-700 pt-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    save();
                  }}
                >
                  {edit === 'source' && (
                    <>
                      <label className="flex flex-col gap-1 flex-1 min-w-48">
                        Exact source
                        <input
                          className={field}
                          required
                          maxLength={510}
                          placeholder="Windows/Security"
                          value={source}
                          onChange={(e) => setSource(e.target.value)}
                        />
                      </label>
                      <label className="flex flex-col gap-1">
                        Silence window (min)
                        <input
                          className={field}
                          required
                          min={1}
                          max={10080}
                          type="number"
                          value={minutes}
                          onChange={(e) => setMinutes(e.target.value)}
                        />
                      </label>
                    </>
                  )}
                  <label className="flex flex-col gap-1 flex-1 min-w-48">
                    Change reason
                    <input
                      required
                      minLength={4}
                      maxLength={300}
                      className={field}
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                    />
                  </label>
                  <button className={action} disabled={busy} type="submit">
                    {edit === 'source' ? 'Save monitor' : 'Confirm retry'}
                  </button>
                  {edit === 'source' &&
                    current.sources.some((s) => s.source === source && s.expectedMinutes > 0) && (
                      <button
                        type="button"
                        disabled={busy || reason.trim().length < 4}
                        className={action}
                        onClick={() => save(true)}
                      >
                        Disable monitor
                      </button>
                    )}
                  <button
                    type="button"
                    disabled={busy}
                    className="text-slate-300 py-2"
                    onClick={() => setEdit('')}
                  >
                    Cancel
                  </button>
                </form>
              )}
            </>
          )}
          {message && (
            <p role="status" className="text-cyan-200">
              {message}
            </p>
          )}
        </>
      )}
    </section>
  );
}
