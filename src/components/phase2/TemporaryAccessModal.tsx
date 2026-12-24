import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { usersApi } from '../../services/api/users';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { Clock, Plus, X, ShieldCheck } from 'lucide-react';

export const TemporaryAccessModal: React.FC<{
  user: { id: string; name: string; role: string } | null;
  permissionCatalog: string[];
  onClose: () => void;
}> = ({ user, permissionCatalog, onClose }) => {
  const qc = useQueryClient();
  const [permCode, setPermCode] = useState(permissionCatalog[0] || 'THREAT_HUNTING');
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState('');
  const [err, setErr] = useState<string | null>(null);

  const grantsQ = useQuery({
    queryKey: ['temp-access', user?.id],
    queryFn: () => usersApi.listTemporaryAccess(user!.id),
    enabled: Boolean(user?.id),
    retry: false,
  });

  const grantMut = useMutation({
    mutationFn: () => usersApi.grantTemporaryAccess(user!.id, { permissionCode: permCode, reason, expiresInMinutes: minutes }),
    onSuccess: () => {
      setReason('');
      setErr(null);
      qc.invalidateQueries({ queryKey: ['temp-access', user?.id] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Grant failed')),
  });

  const revokeMut = useMutation({
    mutationFn: (grantId: string) => usersApi.revokeTemporaryAccess(user!.id, grantId),
    onSuccess: () => {
      setErr(null);
      qc.invalidateQueries({ queryKey: ['temp-access', user?.id] });
    },
    onError: (e: any) => setErr(String(e?.response?.data?.detail || e?.message || 'Revoke failed')),
  });

  if (!user) return null;

  return (
    <Modal
      isOpen={Boolean(user)}
      onClose={onClose}
      title={`TEMPORARY EXPIRING ACCESS — ${user.name}`}
      subtitle={`Current Base Role: ${user.role} · Time-bound elevation audited automatically`}
    >
      <div className="space-y-4 font-mono text-xs">
        {err && <div className="p-2 bg-red-950/60 border border-red-800 rounded text-red-200">{err}</div>}

        <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
          <div className="text-[10px] text-slate-400 uppercase font-bold flex items-center gap-1">
            <Clock className="w-3.5 h-3.5 text-cyan-400" /> Issue Time-Bound Permission Grant
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <select value={permCode} onChange={(e) => setPermCode(e.target.value)} className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200">
              {permissionCatalog.map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
            <input
              type="number"
              min={5}
              max={10080}
              value={minutes}
              onChange={(e) => setMinutes(Number(e.target.value) || 60)}
              placeholder="Minutes (5–10080)"
              className="bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            />
          </div>
          <div className="flex gap-2">
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Change ticket / justification (min 4 chars)..."
              className="flex-1 bg-[#0e1526] border border-[#1f2d47] rounded px-2 py-1.5 text-slate-200"
            />
            <Button
              variant="primary"
              size="xs"
              disabled={reason.trim().length < 4}
              isLoading={grantMut.isPending}
              onClick={() => grantMut.mutate()}
              leftIcon={<Plus className="w-3 h-3" />}
            >
              Grant
            </Button>
          </div>
        </div>

        <div className="space-y-2 max-h-60 overflow-auto">
          {(grantsQ.data || []).length === 0 ? (
            <div className="text-slate-500 text-center py-4">No temporary grants issued for this user.</div>
          ) : (
            (grantsQ.data || []).map((g: any) => (
              <div key={g.id} className="p-2.5 bg-[#080d17] border border-[#182235] rounded flex items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-cyan-300 font-bold">{g.permissionCode}</span>
                    <span className={`px-1.5 py-0.2 rounded text-[10px] ${
                      g.active ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-800/60' : 'bg-slate-800 text-slate-400'
                    }`}>
                      {g.active ? 'ACTIVE' : g.revokedAt ? 'REVOKED' : 'EXPIRED'}
                    </span>
                  </div>
                  <div className="text-[10px] text-slate-400 mt-0.5">{g.reason} · Expires: {new Date(g.expiresAt).toLocaleString()}</div>
                </div>
                {g.active && (
                  <Button variant="secondary" size="xs" isLoading={revokeMut.isPending} onClick={() => revokeMut.mutate(g.id)} leftIcon={<X className="w-3 h-3" />}>
                    Revoke
                  </Button>
                )}
              </div>
            ))
          )}
        </div>

        <div className="flex justify-end pt-2 border-t border-[#182235]">
          <Button variant="ghost" size="xs" onClick={onClose} leftIcon={<ShieldCheck className="w-3 h-3" />}>
            Done
          </Button>
        </div>
      </div>
    </Modal>
  );
};
