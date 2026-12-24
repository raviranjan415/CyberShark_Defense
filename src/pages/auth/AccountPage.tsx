import { useState } from 'react';
import { useAuthStore } from '../../store/authStore';
import { apiClient } from '../../services/api/client';

const card = 'rounded-xl bg-[#0c1422] border border-slate-800 p-5 space-y-3';
const field = 'block w-full border border-slate-700 rounded bg-slate-950 p-2 text-sm';
const button = 'bg-cyan-300 text-slate-950 rounded px-4 py-2 font-semibold disabled:opacity-40';
export default function AccountPage() {
  const { user, logout } = useAuthStore();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [secret, setSecret] = useState('');
  const [code, setCode] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(action: string) {
    setBusy(true);
    setMessage('');
    try {
      if (action === 'password') {
        await apiClient.post('/auth/change-password', { currentPassword: current, newPassword: next });
        await logout();
      } else if (action === 'setup') {
        const { data } = await apiClient.post('/auth/mfa/setup');
        setSecret(data.secret);
      } else {
        await apiClient.post('/auth/mfa/' + action, { code });
        useAuthStore.setState({ user: { ...user!, mfaEnabled: action === 'enable' } });
        setSecret('');
        setCode('');
        setMessage('Authenticator settings updated.');
      }
    } catch (e: any) {
      const detail = e.response?.data?.detail;
      setMessage(typeof detail === 'string' ? detail : 'Could not update account.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-4 max-w-2xl mx-auto text-sm">
      <h1 className="text-2xl font-semibold">Account security</h1>
      <div className={card}>
        <h2>
          {user?.name} · {user?.role}
        </h2>
        <p className="text-slate-400">
          {user?.id} · {user?.email}
        </p>
        <div className="flex flex-wrap gap-2">
          {user?.permissions.map((p) => (
            <span key={p} className="bg-slate-800 text-xs rounded p-1.5">
              {p}
            </span>
          ))}
        </div>
      </div>
      {message && (
        <p role="status" className="text-amber-200">
          {message}
        </p>
      )}
      <div className={card}>
        <h2 className="font-semibold">Authenticator app · {user?.mfaEnabled ? 'Enabled' : 'Off'}</h2>
        {secret && (
          <>
            <p>Enter this private setup key in your authenticator. Keep it out of chat and screenshots.</p>
            <code className="text-cyan-300 break-all">{secret}</code>
          </>
        )}
        {!user?.mfaEnabled && !secret ? (
          <button disabled={busy} className={button} onClick={() => submit('setup')}>
            Set up two-factor login
          </button>
        ) : (
          <>
            <input
              className={field}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              maxLength={6}
              autoComplete="one-time-code"
              placeholder="Six-digit authenticator code"
            />
            <button
              disabled={busy || !/^[0-9]{6}$/.test(code)}
              className={button}
              onClick={() => submit(user?.mfaEnabled ? 'disable' : 'enable')}
            >
              {user?.mfaEnabled ? 'Disable authenticator' : 'Verify and enable'}
            </button>
          </>
        )}
      </div>
      <form
        className={card}
        onSubmit={(e) => {
          e.preventDefault();
          submit('password');
        }}
      >
        <h2 className="font-semibold">Change password</h2>
        <input
          required
          type="password"
          className={field}
          autoComplete="current-password"
          placeholder="Current password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
        />
        <input
          required
          type="password"
          className={field}
          autoComplete="new-password"
          minLength={12}
          maxLength={256}
          placeholder="New password, at least 12 characters"
          value={next}
          onChange={(e) => setNext(e.target.value)}
        />
        <button disabled={busy || next === current} className={button}>
          Save and sign out all sessions
        </button>
      </form>
    </div>
  );
}
