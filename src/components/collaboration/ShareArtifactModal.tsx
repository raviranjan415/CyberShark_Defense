import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  collaborationApi,
  SharedArtifactType,
} from '../../services/api/collaboration';
import { useAuthStore } from '../../store/authStore';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Button';
import { LoadingSpinner } from '../ui/LoadingStates';
import {
  Send,
  Users,
  Hash,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Shield,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export interface ShareArtifactModalProps {
  isOpen: boolean;
  onClose: () => void;
  artifactType: SharedArtifactType;
  artifactId?: string;
  artifactLabel?: string;
  defaultNote?: string;
  extraPayload?: Record<string, any>;
}

export const ShareArtifactModal: React.FC<ShareArtifactModalProps> = ({
  isOpen,
  onClose,
  artifactType,
  artifactId,
  artifactLabel,
  defaultNote,
  extraPayload,
}) => {
  const queryClient = useQueryClient();
  const { user } = useAuthStore();

  const [selectedUserIds, setSelectedUserIds] = useState<string[]>([]);
  const [selectedChannelIds, setSelectedChannelIds] = useState<string[]>([]);
  const [note, setNote] = useState(defaultNote || '');
  const [shareResult, setShareResult] = useState<{
    channelId?: string;
    count: number;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const { data: users, isLoading: loadingUsers, isError: usersError, refetch: refetchUsers } = useQuery({
    queryKey: ['collaboration-users-for-share'],
    queryFn: () => collaborationApi.listUsers(),
    enabled: isOpen,
    retry: false,
  });

  const { data: channels, isLoading: loadingChannels, isError: channelsError, refetch: refetchChannels } = useQuery({
    queryKey: ['collaboration-channels-for-share'],
    queryFn: () => collaborationApi.listChannels(),
    enabled: isOpen,
    retry: false,
  });

  const shareMutation = useMutation({
    mutationFn: () =>
      collaborationApi.shareArtifact({
        recipient_user_ids: selectedUserIds,
        channel_ids: selectedChannelIds,
        artifact_type: artifactType,
        artifact_id: artifactId,
        message: note.trim() || `Shared ${artifactType.replace(/_/g, ' ')}: ${artifactLabel || artifactId || ''}`,
        payload: extraPayload,
      }),
    onSuccess: (res) => {
      setErrorMsg(null);
      setShareResult({
        channelId: res.channelIds?.[0],
        count: res.channelIds?.length || 1,
      });
      queryClient.invalidateQueries({ queryKey: ['collaboration-channels'] });
      queryClient.invalidateQueries({ queryKey: ['collaboration-unread'] });
    },
    onError: (err: any) => {
      setShareResult(null);
      setErrorMsg(
        String(
          err?.response?.data?.detail ||
            err?.message ||
            'Failed to share artifact inside CyberShark SOC Chat.'
        )
      );
    },
  });

  const toggleUser = (uid: string) => {
    setSelectedUserIds((prev) =>
      prev.includes(uid) ? prev.filter((id) => id !== uid) : [...prev, uid]
    );
  };

  const toggleChannel = (cid: string) => {
    setSelectedChannelIds((prev) =>
      prev.includes(cid) ? prev.filter((id) => id !== cid) : [...prev, cid]
    );
  };

  const handleClose = () => {
    setShareResult(null);
    setErrorMsg(null);
    setSelectedUserIds([]);
    setSelectedChannelIds([]);
    onClose();
  };

  const teammates = (users || []).filter((u) => u.id !== user?.id);
  const nonDmChannels = (channels || []).filter((c) => c.channelType !== 'DIRECT');

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      title={
        <div className="flex items-center gap-2 font-mono">
          <Shield className="w-4 h-4 text-cyan-400" />
          <span>SHARE INTERNALLY IN CYBERSHARK SOC CHAT</span>
        </div>
      }
      subtitle={`Artifact: ${artifactType.replace(/_/g, ' ')}${artifactLabel ? ` — ${artifactLabel}` : artifactId ? ` (${artifactId})` : ''}`}
      maxWidth="lg"
    >
      <div className="space-y-4 font-mono text-xs">
        {(usersError || channelsError) && (
          <div className="p-2.5 bg-red-950/60 border border-red-800 rounded text-red-200 flex items-center justify-between gap-2">
            <span>Unable to fetch teammates or SOC channels.</span>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => {
                refetchUsers();
                refetchChannels();
              }}
            >
              Retry
            </Button>
          </div>
        )}

        {errorMsg && (
          <div className="p-2.5 bg-red-950/60 border border-red-800 rounded text-red-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {shareResult ? (
          <div className="p-4 bg-emerald-950/40 border border-emerald-700/80 rounded-lg space-y-3">
            <div className="flex items-center gap-2 text-emerald-300 font-bold">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Shared securely inside CyberShark SOC Chat ({shareResult.count} destination{shareResult.count === 1 ? '' : 's'}).</span>
            </div>
            <p className="text-[11px] text-slate-300 font-sans">
              All participants in the selected channels received an encrypted internal artifact card, and the action was recorded in the SHA-256 audit ledger.
            </p>
            <div className="flex items-center justify-end gap-2 pt-1">
              <Button variant="ghost" size="xs" onClick={handleClose}>
                Close
              </Button>
              <Link
                to={shareResult.channelId ? `/soc-chat?channel=${encodeURIComponent(shareResult.channelId)}` : '/soc-chat'}
                onClick={handleClose}
                className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold inline-flex items-center gap-1.5"
              >
                <span>Open in SOC Chat</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>
        ) : (
          <>
            {(loadingUsers || loadingChannels) ? (
              <LoadingSpinner size="md" text="Loading tenant collaborators and SOC channels..." />
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {/* Teammates Picker (Auto-opens Direct DM) */}
                <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
                  <div className="flex items-center gap-1.5 text-cyan-300 font-bold text-[11px] uppercase">
                    <Users className="w-3.5 h-3.5" />
                    <span>Direct to Analysts ({teammates.length})</span>
                  </div>
                  <div className="space-y-1 max-h-44 overflow-y-auto no-scrollbar">
                    {teammates.length === 0 ? (
                      <div className="text-slate-500 text-[11px]">No other active analysts in this tenant.</div>
                    ) : (
                      teammates.map((u) => {
                        const checked = selectedUserIds.includes(u.id);
                        return (
                          <label
                            key={u.id}
                            className={cn(
                              'flex items-center justify-between gap-2 p-2 rounded border cursor-pointer transition-colors',
                              checked
                                ? 'bg-cyan-950/40 border-cyan-600 text-slate-100'
                                : 'bg-[#0c1220] border-[#16223b] text-slate-300 hover:border-[#2a3f66]'
                            )}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleUser(u.id)}
                                className="rounded border-[#2a3b5c] bg-[#080d17] text-cyan-500"
                              />
                              <div className="truncate">
                                <div className="font-semibold truncate">{u.name}</div>
                                <div className="text-[10px] text-slate-500 truncate">{u.email}</div>
                              </div>
                            </div>
                            <span className="text-[9px] px-1.5 py-0.5 bg-[#121b2f] text-cyan-300 rounded flex-shrink-0">
                              {u.role}
                            </span>
                          </label>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Channels Picker */}
                <div className="bg-[#080d17] border border-[#182235] rounded p-3 space-y-2">
                  <div className="flex items-center gap-1.5 text-indigo-300 font-bold text-[11px] uppercase">
                    <Hash className="w-3.5 h-3.5" />
                    <span>SOC Team &amp; War Rooms ({nonDmChannels.length})</span>
                  </div>
                  <div className="space-y-1 max-h-44 overflow-y-auto no-scrollbar">
                    {nonDmChannels.length === 0 ? (
                      <div className="text-slate-500 text-[11px]">
                        No team or investigation channels yet. Direct shares automatically open encrypted 1-to-1 DMs.
                      </div>
                    ) : (
                      nonDmChannels.map((ch) => {
                        const checked = selectedChannelIds.includes(ch.id);
                        return (
                          <label
                            key={ch.id}
                            className={cn(
                              'flex items-center justify-between gap-2 p-2 rounded border cursor-pointer transition-colors',
                              checked
                                ? 'bg-indigo-950/40 border-indigo-500 text-slate-100'
                                : 'bg-[#0c1220] border-[#16223b] text-slate-300 hover:border-[#2a3f66]'
                            )}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleChannel(ch.id)}
                                className="rounded border-[#2a3b5c] bg-[#080d17] text-indigo-500"
                              />
                              <span className="truncate font-semibold">{ch.name}</span>
                            </div>
                            <span className="text-[9px] px-1.5 py-0.5 bg-[#121b2f] text-indigo-300 rounded flex-shrink-0">
                              {ch.channelType}
                            </span>
                          </label>
                        );
                      })
                    )}
                  </div>
                </div>
              </div>
            )}

            <div>
              <label className="text-[11px] text-slate-400 block mb-1 uppercase">
                Escalation Note / Context (Optional)
              </label>
              <textarea
                rows={2}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Add analysis summary, escalation context, or triage guidance..."
                className="w-full bg-[#080d17] border border-[#1f2d47] rounded p-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-sans"
              />
            </div>

            <div className="flex items-center justify-between border-t border-[#182235] pt-3">
              <span className="text-[10px] text-slate-500">
                Tenant-isolated · SHA-256 audit-logged
              </span>
              <div className="flex items-center gap-2">
                <Button variant="ghost" size="xs" onClick={handleClose}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  size="xs"
                  isLoading={shareMutation.isPending}
                  disabled={selectedUserIds.length === 0 && selectedChannelIds.length === 0}
                  onClick={() => shareMutation.mutate()}
                  leftIcon={<Send className="w-3.5 h-3.5" />}
                >
                  Share Internally
                </Button>
              </div>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
};
