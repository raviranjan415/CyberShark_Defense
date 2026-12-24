import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { USE_MOCK_API, apiClient } from '../../services/api/client';
import { incidentsApi } from '../../services/api/incidents';
import {
  collaborationApi,
  investigationInventoryReportApi,
  ChatChannel,
  ChatMessage,
  CollaboratorUser,
  SharedArtifactType,
  InvestigationInventoryReport,
} from '../../services/api/collaboration';
import { socketService } from '../../services/websocket/socketService';
import { useAuthStore } from '../../store/authStore';
import { Modal } from '../../components/ui/Modal';
import {
  MessageSquare,
  Send,
  Paperclip,
  Users,
  ShieldCheck,
  Lock,
  Plus,
  RefreshCw,
  Pause,
  Play,
  Hash,
  UserCheck,
  Flame,
  FileText,
  FileJson,
  ExternalLink,
  Search,
  AlertCircle,
  X,
  Upload,
  Download,
  Reply,
  Building2,
  Megaphone,
  Bell,
} from 'lucide-react';

const triggerBlobDownload = (blob: Blob, filename: string) => {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
};

export const CollaborationPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const { user } = useAuthStore();

  const [channels, setChannels] = useState<ChatChannel[]>([]);
  const [users, setUsers] = useState<CollaboratorUser[]>([]);
  const [activeChannelId, setActiveChannelId] = useState<string | null>(searchParams.get('channel'));
  const [activeChannel, setActiveChannel] = useState<ChatChannel | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [loadingChannels, setLoadingChannels] = useState(true);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [channelFilter, setChannelFilter] = useState('');

  // Live polling + composer states
  const [pollingPaused, setPollingPaused] = useState(false);
  const [messageBody, setMessageBody] = useState('');
  const [sending, setSending] = useState(false);

  // Artifact attachment drawer
  const [attachOpen, setAttachOpen] = useState(false);
  const [attachType, setAttachType] = useState<SharedArtifactType>('INCIDENT');
  const [attachId, setAttachId] = useState('');
  const [attachTitle, setAttachTitle] = useState('');
  const [attachInvestigationId, setAttachInvestigationId] = useState('');
  const [attachCsqlQuery, setAttachCsqlQuery] = useState('');
  const [incidentsList, setIncidentsList] = useState<any[]>([]);
  const [investigationsList, setInvestigationsList] = useState<any[]>([]);
  const [reportsForAttach, setReportsForAttach] = useState<InvestigationInventoryReport[]>([]);

  // New Channel / DM Modals
  const [dmModalOpen, setDmModalOpen] = useState(false);
  const [teamModalOpen, setTeamModalOpen] = useState(false);
  const [newTeamName, setNewTeamName] = useState('');
  const [newTeamType, setNewTeamType] = useState<'TEAM' | 'INVESTIGATION' | 'DEPARTMENT' | 'ANNOUNCEMENT'>('TEAM');
  const [newTeamDepartment, setNewTeamDepartment] = useState('');
  const [newTeamInvestigationId, setNewTeamInvestigationId] = useState('');
  const [selectedMemberIds, setSelectedMemberIds] = useState<string[]>([]);
  const [creatingChannel, setCreatingChannel] = useState(false);
  const [exportingKey, setExportingKey] = useState<string | null>(null);
  const [presenceStatus, setPresenceStatus] = useState<'ONLINE' | 'BUSY' | 'AWAY' | 'OFFLINE'>('ONLINE');
  const [chatMentionsEnabled, setChatMentionsEnabled] = useState(true);
  const [replyToMsg, setReplyToMsg] = useState<ChatMessage | null>(null);
  const [msgSearchQuery, setMsgSearchQuery] = useState('');
  const [msgSearchResults, setMsgSearchResults] = useState<ChatMessage[] | null>(null);
  const [uploadingAtt, setUploadingAtt] = useState(false);

  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  const loadChannelsAndUsers = useCallback(async () => {
    if (USE_MOCK_API) {
      setLoadingChannels(false);
      return;
    }
    try {
      const [chList, uList] = await Promise.all([
        collaborationApi.listChannels(),
        collaborationApi.listUsers().catch(() => []),
      ]);
      setChannels(chList);
      setUsers(uList);

      const urlChannel = searchParams.get('channel');
      if (urlChannel) {
        setActiveChannelId(urlChannel);
      } else if (!activeChannelId && chList.length > 0) {
        setActiveChannelId(chList[0].id);
      }
      setErrorMsg(null);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load SOC chat channels'));
    } finally {
      setLoadingChannels(false);
    }
  }, [activeChannelId, searchParams]);

  const loadMessages = useCallback(
    async (channelId: string, silent = false) => {
      if (USE_MOCK_API || !channelId) return;
      if (!silent) setLoadingMessages(true);
      try {
        const res = await collaborationApi.getMessages(channelId, { limit: 150 });
        setActiveChannel(res.channel);
        setMessages(res.messages);
        if (res.channel?.investigationId) {
          setAttachInvestigationId((prev) => prev || res.channel.investigationId || '');
        }
        await collaborationApi.markChannelRead(channelId).catch(() => null);
        setChannels((prev) =>
          prev.map((c) => (c.id === channelId ? { ...c, unreadCount: 0 } : c))
        );
        setErrorMsg(null);
      } catch (e: any) {
        setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to load channel messages'));
      } finally {
        if (!silent) setLoadingMessages(false);
      }
    },
    []
  );

  // Initial load + helper artifact lists
  useEffect(() => {
    loadChannelsAndUsers();
    if (!USE_MOCK_API) {
      incidentsApi.getIncidents().then(setIncidentsList).catch(() => {});
      apiClient
        .get('/investigations')
        .then((res) => setInvestigationsList(res.data || []))
        .catch(() => {});
    }
  }, [loadChannelsAndUsers]);

  // Sync URL query param -> activeChannelId
  useEffect(() => {
    const urlCh = searchParams.get('channel');
    if (urlCh && urlCh !== activeChannelId) {
      setActiveChannelId(urlCh);
    }
  }, [searchParams, activeChannelId]);

  // Load messages whenever active channel changes
  useEffect(() => {
    if (activeChannelId) {
      loadMessages(activeChannelId, false);
    }
  }, [activeChannelId, loadMessages]);

  // Auto-load investigation reports when attaching INVESTIGATION_REPORT
  useEffect(() => {
    if (attachOpen && attachType === 'INVESTIGATION_REPORT' && attachInvestigationId && !USE_MOCK_API) {
      investigationInventoryReportApi
        .listReports(attachInvestigationId)
        .then(setReportsForAttach)
        .catch(() => setReportsForAttach([]));
    }
  }, [attachOpen, attachType, attachInvestigationId]);

  // Auto-scroll message feed on new arrivals
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, activeChannelId]);

  // WebSocket live collaboration events + 5s polling fallback
  useEffect(() => {
    if (USE_MOCK_API) return;

    const unsub = socketService.subscribeMessage((rawMsg) => {
      const msgAny = rawMsg as any;
      if (msgAny?.type !== 'collaboration_message' || !msgAny?.payload) return;
      const incoming = msgAny.payload as ChatMessage;
      if (incoming.channelId === activeChannelId) {
        setMessages((prev) => (prev.some((m) => m.id === incoming.id) ? prev : [...prev, incoming]));
        collaborationApi.markChannelRead(incoming.channelId).catch(() => null);
      }
      loadChannelsAndUsers();
    });

    const interval = window.setInterval(() => {
      if (pollingPaused) return;
      loadChannelsAndUsers();
      if (activeChannelId) {
        loadMessages(activeChannelId, true);
      }
    }, 5000);

    return () => {
      unsub();
      clearInterval(interval);
    };
  }, [activeChannelId, pollingPaused, loadChannelsAndUsers, loadMessages]);

  const handleSelectChannel = (chId: string) => {
    setActiveChannelId(chId);
    setSearchParams({ channel: chId });
  };

  const handleSendMessage = async () => {
    if (!activeChannelId || (!messageBody.trim() && !attachOpen)) return;
    if (attachOpen && !attachId.trim() && attachType !== 'CSQL_QUERY') {
      setErrorMsg('Please select or enter an Artifact ID before sending with an attachment.');
      return;
    }
    setSending(true);
    setErrorMsg(null);
    try {
      let msgType: ChatMessage['messageType'] = 'TEXT';
      let sharedPayload: Record<string, any> | undefined;

      if (attachOpen) {
        msgType = attachType === 'INVESTIGATION_REPORT' ? 'SHARED_REPORT' : 'SHARED_ARTIFACT';
        sharedPayload = {
          title: attachTitle.trim() || `${attachType} ${attachId || ''}`.trim(),
          investigationId: attachInvestigationId || undefined,
          query: attachType === 'CSQL_QUERY' ? attachCsqlQuery.trim() || attachId.trim() : undefined,
        };
        if (attachType === 'INVESTIGATION_REPORT') {
          const matchedRep = reportsForAttach.find((r) => r.id === attachId);
          if (matchedRep) {
            sharedPayload = {
              ...sharedPayload,
              title: matchedRep.title,
              investigationId: matchedRep.investigationId,
              requiredLevel: matchedRep.requiredLevel,
              status: matchedRep.status,
              reportSha256: matchedRep.reportSha256,
              assetsCount: matchedRep.inventorySnapshot?.assetsCount ?? 0,
              correlatedHistoricalIncidentCount:
                matchedRep.historySummary?.correlatedHistoricalIncidentCount ?? 0,
            };
          }
        }
      }

      const sent = await collaborationApi.sendMessage(activeChannelId, {
        body:
          messageBody.trim() ||
          `Shared ${attachType}${attachId ? ` ${attachId}` : ''}`,
        message_type: msgType,
        shared_artifact_type: attachOpen ? attachType : undefined,
        shared_artifact_id: attachOpen ? attachId.trim() || attachCsqlQuery.trim() || 'query' : undefined,
        shared_artifact_payload: sharedPayload,
        reply_to_message_id: replyToMsg?.id,
        client_message_id: `C-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      });

      setMessages((prev) => (prev.some((m) => m.id === sent.id) ? prev : [...prev, sent]));
      setMessageBody('');
      setReplyToMsg(null);
      if (attachOpen) {
        setAttachOpen(false);
        setAttachId('');
        setAttachTitle('');
        setAttachCsqlQuery('');
      }
      await loadChannelsAndUsers();
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to send message'));
    } finally {
      setSending(false);
    }
  };

  const handleStartDM = async (peer: CollaboratorUser) => {
    setCreatingChannel(true);
    setErrorMsg(null);
    try {
      const ch = await collaborationApi.createOrOpenChannel({
        channel_type: 'DIRECT',
        recipient_user_id: peer.id,
      });
      setDmModalOpen(false);
      await loadChannelsAndUsers();
      handleSelectChannel(ch.id);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to open direct message'));
    } finally {
      setCreatingChannel(false);
    }
  };

  const handleCreateTeamOrWarRoom = async () => {
    if (!newTeamName.trim() && (newTeamType === 'TEAM' || newTeamType === 'DEPARTMENT')) return;
    setCreatingChannel(true);
    setErrorMsg(null);
    try {
      const ch = await collaborationApi.createOrOpenChannel({
        channel_type: newTeamType,
        name:
          newTeamName.trim() ||
          (newTeamInvestigationId ? `${newTeamInvestigationId} War Room` : undefined),
        investigation_id: newTeamType === 'INVESTIGATION' ? newTeamInvestigationId || undefined : undefined,
        department: newTeamType === 'DEPARTMENT' ? newTeamDepartment.trim() || 'SOC Operations' : undefined,
        announcement_only: newTeamType === 'ANNOUNCEMENT',
        member_user_ids: selectedMemberIds,
      });
      setTeamModalOpen(false);
      setNewTeamName('');
      setNewTeamDepartment('');
      setSelectedMemberIds([]);
      setNewTeamInvestigationId('');
      await loadChannelsAndUsers();
      handleSelectChannel(ch.id);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Failed to create channel'));
    } finally {
      setCreatingChannel(false);
    }
  };

  const handleSearchMessages = async () => {
    if (!msgSearchQuery.trim()) {
      setMsgSearchResults(null);
      return;
    }
    try {
      const res = await collaborationApi.searchMessages(msgSearchQuery.trim());
      setMsgSearchResults(res.results || []);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Message search failed'));
    }
  };

  const handleUploadAttachment = async (fileObj: File) => {
    if (!activeChannelId) return;
    setUploadingAtt(true);
    setErrorMsg(null);
    try {
      const form = new FormData();
      form.append('file', fileObj);
      form.append('body', messageBody.trim() || `Uploaded ${fileObj.name}`);
      form.append('client_message_id', `ATT-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`);
      if (replyToMsg?.id) form.append('reply_to_message_id', replyToMsg.id);
      const sent = await collaborationApi.uploadAttachment(activeChannelId, form);
      setMessages((prev) => (prev.some((m) => m.id === sent.id) ? prev : [...prev, sent]));
      setMessageBody('');
      setReplyToMsg(null);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Attachment upload failed'));
    } finally {
      setUploadingAtt(false);
    }
  };

  const handleDownloadAttachment = async (msgId: string, filename: string) => {
    try {
      const res = await apiClient.get(`/collaboration/attachments/${encodeURIComponent(msgId)}/download`, {
        responseType: 'blob',
      });
      triggerBlobDownload(res.data as Blob, filename);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || 'Attachment download blocked'));
    }
  };

  const handleDownloadSharedReport = async (
    investigationId: string,
    reportId: string,
    format: 'pdf' | 'json'
  ) => {
    const key = `${reportId}-${format}`;
    setExportingKey(key);
    try {
      const { blob, filename } = await investigationInventoryReportApi.exportReportBlob(
        investigationId,
        reportId,
        format
      );
      triggerBlobDownload(blob, filename);
    } catch (e: any) {
      setErrorMsg(String(e?.response?.data?.detail || e?.message || `Failed to download ${format.toUpperCase()}`));
    } finally {
      setExportingKey(null);
    }
  };

  const getChannelDisplayName = (ch: ChatChannel): string => {
    if (ch.channelType === 'DIRECT') {
      const peer = ch.members?.find((m) => m.userId !== user?.id);
      if (peer) return `${peer.name} (${peer.role || 'Analyst'})`;
    }
    return ch.name;
  };

  const filteredChannels = channels.filter((c) =>
    getChannelDisplayName(c).toLowerCase().includes(channelFilter.toLowerCase()) ||
    (c.investigationId || '').toLowerCase().includes(channelFilter.toLowerCase())
  );

  const directChannels = filteredChannels.filter((c) => c.channelType === 'DIRECT');
  const teamChannels = filteredChannels.filter((c) => c.channelType === 'TEAM');
  const departmentChannels = filteredChannels.filter((c) => c.channelType === 'DEPARTMENT');
  const announcementChannels = filteredChannels.filter((c) => c.channelType === 'ANNOUNCEMENT');
  const warRoomChannels = filteredChannels.filter((c) => c.channelType === 'INVESTIGATION');
  const peerUsers = users.filter((u) => u.id !== user?.id);

  return (
    <div className="space-y-4 font-mono">
      {/* Header & Org Security Banner */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-[#0c1220] border border-[#182235] rounded-lg p-3.5">
        <div>
          <div className="flex items-center gap-2 text-cyan-400">
            <MessageSquare className="w-4 h-4" />
            <h1 className="text-sm font-bold uppercase tracking-wider text-white">
              Internal SOC Chat & Secure Sharing
            </h1>
            <span className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-700/60 text-emerald-300 text-[10px] font-bold flex items-center gap-1">
              <Lock className="w-3 h-3" />
              <span>ORG-ISOLATED</span>
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>
              Org-Scoped Internal Channel • No Public Links • All Messages & Artifact Shares Audited
            </span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={presenceStatus}
            onChange={(e) => {
              const st = e.target.value as any;
              setPresenceStatus(st);
              collaborationApi.updatePresence(st).catch(() => null);
            }}
            className="px-2 py-1.5 bg-[#121b2f] border border-[#1e2d47] rounded text-xs text-emerald-300"
            title="Presence Status"
          >
            <option value="ONLINE">● ONLINE</option>
            <option value="BUSY">● BUSY</option>
            <option value="AWAY">● AWAY</option>
            <option value="OFFLINE">○ OFFLINE</option>
          </select>
          <button
            onClick={() => {
              const next = !chatMentionsEnabled;
              setChatMentionsEnabled(next);
              collaborationApi.updateNotificationPreferences({ chatMentions: next }).catch(() => null);
            }}
            className="px-2 py-1.5 bg-[#121b2f] border border-[#1e2d47] rounded text-xs text-slate-300 flex items-center gap-1"
            title="Toggle @mention alert notifications"
          >
            <Bell className={`w-3.5 h-3.5 ${chatMentionsEnabled ? 'text-cyan-400' : 'text-slate-500'}`} />
            <span>{chatMentionsEnabled ? 'Mentions On' : 'Muted'}</span>
          </button>
          <button
            onClick={() => setPollingPaused((p) => !p)}
            className="px-2.5 py-1.5 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] rounded text-xs text-slate-300 flex items-center gap-1.5"
          >
            {pollingPaused ? <Play className="w-3.5 h-3.5 text-emerald-400" /> : <Pause className="w-3.5 h-3.5 text-amber-400" />}
            <span>{pollingPaused ? 'Resume Sync' : 'Live Sync (5s)'}</span>
          </button>
          <button
            onClick={() => {
              loadChannelsAndUsers();
              if (activeChannelId) loadMessages(activeChannelId, false);
            }}
            className="px-2.5 py-1.5 bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] rounded text-xs text-slate-300 flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => setDmModalOpen(true)}
            disabled={USE_MOCK_API}
            className="px-3 py-1.5 bg-[#121b2f] hover:bg-cyan-950 border border-[#1e2d47] text-cyan-300 rounded text-xs font-bold flex items-center gap-1.5 disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Direct Message</span>
          </button>
          <button
            onClick={() => setTeamModalOpen(true)}
            disabled={USE_MOCK_API}
            className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold flex items-center gap-1.5 disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Team / War Room</span>
          </button>
        </div>
      </div>

      {USE_MOCK_API && (
        <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-800/50 text-xs text-amber-300">
          Demo Mode is enabled (`VITE_DEMO_MODE=true`). Internal SOC Chat requires live CyberShark backend authentication.
        </div>
      )}

      {errorMsg && (
        <div className="p-2.5 rounded-lg bg-red-950/40 border border-red-800/70 text-xs text-red-300 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* 2-Pane Split Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left Pane: Channels & Collaborators */}
        <div className="lg:col-span-4 bg-[#0c1220] border border-[#182235] rounded-lg p-3 space-y-3 h-[74vh] flex flex-col">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={channelFilter}
              onChange={(e) => setChannelFilter(e.target.value)}
              placeholder="Filter channels, peers, cases..."
              className="w-full bg-[#060a12] border border-[#1e2d47] rounded pl-8 pr-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex gap-1.5">
            <input
              type="text"
              value={msgSearchQuery}
              onChange={(e) => setMsgSearchQuery(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSearchMessages()}
              placeholder="Search org message history..."
              className="flex-1 bg-[#060a12] border border-[#1e2d47] rounded px-2.5 py-1 text-[11px] text-slate-200"
            />
            <button onClick={handleSearchMessages} className="px-2 py-1 bg-[#121b2f] border border-[#1e2d47] rounded text-[11px] text-cyan-300">
              Find
            </button>
          </div>

          {msgSearchResults !== null && (
            <div className="p-2 rounded bg-[#070b14] border border-cyan-800/60 space-y-1 max-h-36 overflow-y-auto">
              <div className="flex justify-between text-[10px] text-cyan-300 font-bold">
                <span>Search Hits ({msgSearchResults.length})</span>
                <button onClick={() => setMsgSearchResults(null)}>Clear</button>
              </div>
              {msgSearchResults.map((hit) => (
                <button
                  key={hit.id}
                  onClick={() => { handleSelectChannel(hit.channelId); setMsgSearchResults(null); }}
                  className="w-full text-left p-1 rounded hover:bg-[#121b2f] text-[10px] text-slate-300 truncate block"
                >
                  [{hit.senderName}] {hit.body}
                </button>
              ))}
            </div>
          )}

          <div className="flex-1 overflow-y-auto space-y-4 no-scrollbar">
            {loadingChannels ? (
              <div className="p-4 text-center text-xs text-slate-500">Loading SOC channels...</div>
            ) : (
              <>
                {/* Team Channels */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[10px] font-bold text-slate-400 uppercase px-1">
                    <span className="flex items-center gap-1">
                      <Hash className="w-3 h-3 text-cyan-400" />
                      Team Channels ({teamChannels.length})
                    </span>
                  </div>
                  {teamChannels.length === 0 ? (
                    <div className="text-[10px] text-slate-500 px-2 py-1">No team channels found</div>
                  ) : (
                    teamChannels.map((ch) => (
                      <button
                        key={ch.id}
                        onClick={() => handleSelectChannel(ch.id)}
                        className={`w-full text-left p-2 rounded border transition-all ${
                          activeChannelId === ch.id
                            ? 'bg-[#121b2f] border-cyan-600/80 text-white'
                            : 'bg-[#070b14] border-[#16223b] text-slate-300 hover:bg-[#0e1626]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold truncate"># {getChannelDisplayName(ch)}</span>
                          {ch.unreadCount > 0 && (
                            <span className="px-1.5 py-0.5 rounded-full bg-red-600 text-white text-[9px] font-bold">
                              {ch.unreadCount}
                            </span>
                          )}
                        </div>
                        {ch.lastMessage && (
                          <div className="text-[10px] text-slate-500 truncate mt-0.5">
                            {ch.lastMessage.senderName}: {ch.lastMessage.body}
                          </div>
                        )}
                      </button>
                    ))
                  )}
                </div>

                {/* Announcements & Department Channels */}
                {(announcementChannels.length > 0 || departmentChannels.length > 0) && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-[10px] font-bold text-slate-400 uppercase px-1">
                      <span className="flex items-center gap-1">
                        <Megaphone className="w-3 h-3 text-purple-400" />
                        Announcements &amp; Depts ({announcementChannels.length + departmentChannels.length})
                      </span>
                    </div>
                    {[...announcementChannels, ...departmentChannels].map((ch) => (
                      <button
                        key={ch.id}
                        onClick={() => handleSelectChannel(ch.id)}
                        className={`w-full text-left p-2 rounded border transition-all ${
                          activeChannelId === ch.id
                            ? 'bg-[#121b2f] border-purple-500/80 text-white'
                            : 'bg-[#070b14] border-[#16223b] text-slate-300 hover:bg-[#0e1626]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold truncate inline-flex items-center gap-1">
                            {ch.channelType === 'ANNOUNCEMENT' ? <Megaphone className="w-3 h-3 text-purple-400" /> : <Building2 className="w-3 h-3 text-indigo-400" />}
                            {getChannelDisplayName(ch)}
                          </span>
                          {ch.unreadCount > 0 && (
                            <span className="px-1.5 py-0.5 rounded-full bg-red-600 text-white text-[9px] font-bold">
                              {ch.unreadCount}
                            </span>
                          )}
                        </div>
                      </button>
                    ))}
                  </div>
                )}

                {/* Investigation War Rooms */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[10px] font-bold text-slate-400 uppercase px-1">
                    <span className="flex items-center gap-1">
                      <Flame className="w-3 h-3 text-amber-400" />
                      Investigation War Rooms ({warRoomChannels.length})
                    </span>
                  </div>
                  {warRoomChannels.length === 0 ? (
                    <div className="text-[10px] text-slate-500 px-2 py-1">
                      Open a War Room from an Investigation or Incident
                    </div>
                  ) : (
                    warRoomChannels.map((ch) => (
                      <button
                        key={ch.id}
                        onClick={() => handleSelectChannel(ch.id)}
                        className={`w-full text-left p-2 rounded border transition-all ${
                          activeChannelId === ch.id
                            ? 'bg-[#121b2f] border-amber-500/80 text-white'
                            : 'bg-[#070b14] border-[#16223b] text-slate-300 hover:bg-[#0e1626]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold truncate text-amber-200">
                            {getChannelDisplayName(ch)}
                          </span>
                          {ch.unreadCount > 0 && (
                            <span className="px-1.5 py-0.5 rounded-full bg-red-600 text-white text-[9px] font-bold">
                              {ch.unreadCount}
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] text-slate-500 truncate mt-0.5">
                          Case: {ch.investigationId || 'Linked'} • {ch.members?.length || 0} analysts
                        </div>
                      </button>
                    ))
                  )}
                </div>

                {/* Direct Messages */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[10px] font-bold text-slate-400 uppercase px-1">
                    <span className="flex items-center gap-1">
                      <UserCheck className="w-3 h-3 text-emerald-400" />
                      Direct Messages ({directChannels.length})
                    </span>
                  </div>
                  {directChannels.length === 0 ? (
                    <div className="text-[10px] text-slate-500 px-2 py-1">
                      Start a Direct Message with any org analyst
                    </div>
                  ) : (
                    directChannels.map((ch) => (
                      <button
                        key={ch.id}
                        onClick={() => handleSelectChannel(ch.id)}
                        className={`w-full text-left p-2 rounded border transition-all ${
                          activeChannelId === ch.id
                            ? 'bg-[#121b2f] border-emerald-500/80 text-white'
                            : 'bg-[#070b14] border-[#16223b] text-slate-300 hover:bg-[#0e1626]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold truncate">{getChannelDisplayName(ch)}</span>
                          {ch.unreadCount > 0 && (
                            <span className="px-1.5 py-0.5 rounded-full bg-red-600 text-white text-[9px] font-bold">
                              {ch.unreadCount}
                            </span>
                          )}
                        </div>
                        {ch.lastMessage && (
                          <div className="text-[10px] text-slate-500 truncate mt-0.5">
                            {ch.lastMessage.body}
                          </div>
                        )}
                      </button>
                    ))
                  )}
                </div>
              </>
            )}
          </div>
        </div>

        {/* Right Pane: Active Chat & Shared Artifact Feed */}
        <div className="lg:col-span-8 bg-[#0c1220] border border-[#182235] rounded-lg flex flex-col h-[74vh]">
          {activeChannel ? (
            <>
              {/* Active Channel Header */}
              <div className="p-3 border-b border-[#182235] flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="px-1.5 py-0.5 rounded bg-[#121b2f] border border-[#1e2d47] text-[9px] font-bold text-cyan-300 uppercase">
                      {activeChannel.channelType}
                    </span>
                    <h2 className="text-sm font-bold text-white">{getChannelDisplayName(activeChannel)}</h2>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-400 mt-1">
                    <span className="flex items-center gap-1">
                      <Users className="w-3 h-3 text-slate-400" />
                      {activeChannel.members?.length || 0} org members
                    </span>
                    <span className="text-slate-600">•</span>
                    <span className="truncate max-w-md">
                      {activeChannel.members
                        ?.slice(0, 4)
                        .map((m) => `${m.name}${m.role ? ` (${m.role})` : ''}`)
                        .join(', ')}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {activeChannel.investigationId && (
                    <Link
                      to={`/investigations?id=${encodeURIComponent(activeChannel.investigationId)}`}
                      className="px-2.5 py-1 rounded bg-[#121b2f] hover:bg-cyan-950 border border-[#1e2d47] text-[11px] text-cyan-300 flex items-center gap-1"
                    >
                      <ExternalLink className="w-3 h-3" />
                      <span>Open {activeChannel.investigationId}</span>
                    </Link>
                  )}
                  {activeChannel.incidentId && (
                    <Link
                      to={`/incidents/${encodeURIComponent(activeChannel.incidentId)}`}
                      className="px-2.5 py-1 rounded bg-[#121b2f] hover:bg-red-950 border border-[#1e2d47] text-[11px] text-red-300 flex items-center gap-1"
                    >
                      <ExternalLink className="w-3 h-3" />
                      <span>Open {activeChannel.incidentId}</span>
                    </Link>
                  )}
                </div>
              </div>

              {/* Message Feed */}
              <div className="flex-1 overflow-y-auto p-3.5 space-y-3 no-scrollbar">
                {loadingMessages && messages.length === 0 ? (
                  <div className="text-center text-xs text-slate-500 p-8">Loading channel history...</div>
                ) : messages.length === 0 ? (
                  <div className="text-center text-xs text-slate-500 p-8">
                    No messages yet in this internal channel. Start the conversation or attach a SOC artifact.
                  </div>
                ) : (
                  messages.map((msg) => {
                    const isSelf = msg.senderId === user?.id;
                    const isShared =
                      msg.messageType === 'SHARED_REPORT' ||
                      msg.messageType === 'SHARED_ARTIFACT' ||
                      Boolean(msg.sharedArtifactType);
                    const payload = msg.sharedArtifactPayload || {};
                    const invIdForReport = payload.investigationId || activeChannel.investigationId;

                    return (
                      <div
                        key={msg.id}
                        className={`p-3 rounded-lg border space-y-2 ${
                          msg.messageType === 'SYSTEM'
                            ? 'bg-[#070b14] border-[#182235] text-slate-400'
                            : isSelf
                            ? 'bg-[#0e192d] border-cyan-800/60'
                            : 'bg-[#070b14] border-[#16223b]'
                        }`}
                      >
                        <div className="flex items-center justify-between text-[10px]">
                          <div className="flex items-center gap-2">
                            <span className="font-bold text-cyan-300">{msg.senderName}</span>
                            <span className="px-1.5 py-0.2 rounded bg-[#121b2f] border border-[#1e2d47] text-slate-400">
                              {msg.senderRole}
                            </span>
                            {isSelf && <span className="text-emerald-400 font-bold">(You)</span>}
                          </div>
                          <div className="flex items-center gap-2">
                            <button
                              onClick={() => setReplyToMsg(msg)}
                              className="text-slate-400 hover:text-cyan-300 inline-flex items-center gap-0.5"
                              title="Reply to message"
                            >
                              <Reply className="w-3 h-3" /> Reply
                            </button>
                            <span className="text-slate-500">
                              {msg.createdAt ? new Date(msg.createdAt).toLocaleString() : ''}
                            </span>
                          </div>
                        </div>

                        {msg.replyToMessageId && (
                          <div className="px-2 py-1 rounded bg-[#0c1220] border-l-2 border-l-cyan-500 text-[10px] text-slate-400">
                            Replying to thread message {msg.replyToMessageId}
                          </div>
                        )}

                        <div className="text-xs text-slate-100 whitespace-pre-wrap leading-relaxed">
                          {msg.body}
                        </div>

                        {msg.mentions && msg.mentions.length > 0 && (
                          <div className="text-[10px] text-cyan-300">
                            Mentions: {msg.mentions.join(', ')}
                          </div>
                        )}

                        {msg.attachment?.name && (
                          <div className="p-2 rounded bg-[#0c1220] border border-[#1e2d47] flex items-center justify-between gap-2 text-[11px]">
                            <div>
                              <span className="font-bold text-slate-200">{msg.attachment.name}</span>{' '}
                              <span className={`px-1.5 py-0.2 rounded text-[9px] font-bold ${
                                msg.attachment.status === 'QUARANTINED'
                                  ? 'bg-red-950 text-red-300 border border-red-800'
                                  : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                              }`}>
                                {msg.attachment.status}
                              </span>
                            </div>
                            {msg.attachment.status !== 'QUARANTINED' && (
                              <button
                                onClick={() => handleDownloadAttachment(msg.id, msg.attachment!.name!)}
                                className="px-2 py-0.5 rounded bg-[#121b2f] border border-[#1e2d47] text-cyan-300 inline-flex items-center gap-1"
                              >
                                <Download className="w-3 h-3" /> Download
                              </button>
                            )}
                          </div>
                        )}

                        {/* Rich Internal Shared Artifact Card */}
                        {isShared && msg.sharedArtifactType && (
                          <div className="p-2.5 rounded bg-[#0c1220] border border-indigo-700/60 space-y-2">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="px-1.5 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-700/70 text-[9px] font-bold uppercase">
                                  {msg.sharedArtifactType}
                                </span>
                                {msg.sharedArtifactId && (
                                  <span className="text-[11px] font-bold text-cyan-300">
                                    {msg.sharedArtifactId}
                                  </span>
                                )}
                              </div>
                              {payload.requiredLevel && (
                                <span className="px-1.5 py-0.5 rounded bg-purple-950/60 border border-purple-700/60 text-purple-300 text-[9px] font-bold">
                                  Level: {payload.requiredLevel}
                                </span>
                              )}
                            </div>

                            {payload.title && (
                              <div className="text-[11px] font-semibold text-white">{payload.title}</div>
                            )}

                            {msg.sharedArtifactType === 'INVESTIGATION_REPORT' && (
                              <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-400">
                                {payload.assetsCount !== undefined && <span>Assets: {payload.assetsCount}</span>}
                                {payload.correlatedHistoricalIncidentCount !== undefined && (
                                  <span>Historical Correlations: {payload.correlatedHistoricalIncidentCount}</span>
                                )}
                                {payload.reportSha256 && (
                                  <span className="font-mono">
                                    SHA-256: {String(payload.reportSha256).slice(0, 14)}...
                                  </span>
                                )}
                              </div>
                            )}

                            {msg.sharedArtifactType === 'CSQL_QUERY' && payload.query && (
                              <div className="p-2 rounded bg-[#060a12] border border-[#1e2d47] text-[10px] text-emerald-300 font-mono">
                                {payload.query}
                              </div>
                            )}

                            <div className="flex flex-wrap items-center gap-2 pt-1">
                              {msg.sharedArtifactType === 'INVESTIGATION_REPORT' &&
                                invIdForReport &&
                                msg.sharedArtifactId && (
                                  <>
                                    <button
                                      onClick={() =>
                                        handleDownloadSharedReport(
                                          invIdForReport,
                                          msg.sharedArtifactId!,
                                          'pdf'
                                        )
                                      }
                                      disabled={exportingKey === `${msg.sharedArtifactId}-pdf`}
                                      className="px-2 py-1 rounded bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-[10px] text-slate-200 flex items-center gap-1"
                                    >
                                      <FileText className="w-3 h-3 text-rose-400" />
                                      <span>Download PDF</span>
                                    </button>
                                    <button
                                      onClick={() =>
                                        handleDownloadSharedReport(
                                          invIdForReport,
                                          msg.sharedArtifactId!,
                                          'json'
                                        )
                                      }
                                      disabled={exportingKey === `${msg.sharedArtifactId}-json`}
                                      className="px-2 py-1 rounded bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-[10px] text-slate-200 flex items-center gap-1"
                                    >
                                      <FileJson className="w-3 h-3 text-amber-400" />
                                      <span>Download JSON</span>
                                    </button>
                                    <Link
                                      to={`/investigations?id=${encodeURIComponent(invIdForReport)}`}
                                      className="px-2 py-1 rounded bg-cyan-950/70 hover:bg-cyan-900 border border-cyan-700/60 text-[10px] text-cyan-200 flex items-center gap-1"
                                    >
                                      <ExternalLink className="w-3 h-3" />
                                      <span>Open Investigation</span>
                                    </Link>
                                  </>
                                )}

                              {msg.sharedArtifactType === 'INCIDENT' && msg.sharedArtifactId && (
                                <Link
                                  to={`/incidents/${encodeURIComponent(msg.sharedArtifactId)}`}
                                  className="px-2 py-1 rounded bg-red-950/60 hover:bg-red-900 border border-red-700/60 text-[10px] text-red-200 flex items-center gap-1"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  <span>Open Incident</span>
                                </Link>
                              )}

                              {msg.sharedArtifactType === 'EVIDENCE' && (
                                <Link
                                  to="/evidence"
                                  className="px-2 py-1 rounded bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-[10px] text-cyan-200 flex items-center gap-1"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  <span>Inspect DFIR Evidence</span>
                                </Link>
                              )}

                              {msg.sharedArtifactType === 'ASSET_INVENTORY' && (
                                <Link
                                  to={
                                    msg.sharedArtifactId
                                      ? `/assets/${encodeURIComponent(msg.sharedArtifactId)}`
                                      : '/assets'
                                  }
                                  className="px-2 py-1 rounded bg-[#121b2f] hover:bg-[#192642] border border-[#1e2d47] text-[10px] text-cyan-200 flex items-center gap-1"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  <span>View Endpoint Inventory</span>
                                </Link>
                              )}

                              {msg.sharedArtifactType === 'CSQL_QUERY' && (
                                <Link
                                  to={`/search?q=${encodeURIComponent(
                                    payload.query || msg.sharedArtifactId || ''
                                  )}`}
                                  className="px-2 py-1 rounded bg-emerald-950/60 hover:bg-emerald-900 border border-emerald-700/60 text-[10px] text-emerald-200 flex items-center gap-1"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  <span>Run in CSQL Search</span>
                                </Link>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
                <div ref={messagesEndRef} />
              </div>

              {/* Optional Inline Artifact Attachment Drawer */}
              {attachOpen && (
                <div className="mx-3 mb-2 p-2.5 rounded bg-[#070b14] border border-indigo-700/60 space-y-2 text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-indigo-300 uppercase">
                      Attach Internal SOC Artifact
                    </span>
                    <button
                      onClick={() => setAttachOpen(false)}
                      className="text-slate-400 hover:text-white"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <div>
                      <label className="text-[10px] text-slate-400 block mb-1">Artifact Type</label>
                      <select
                        value={attachType}
                        onChange={(e) => {
                          setAttachType(e.target.value as SharedArtifactType);
                          setAttachId('');
                        }}
                        className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-100"
                      >
                        <option value="INCIDENT">INCIDENT</option>
                        <option value="INVESTIGATION_REPORT">INVESTIGATION_REPORT</option>
                        <option value="EVIDENCE">EVIDENCE</option>
                        <option value="ASSET_INVENTORY">ASSET_INVENTORY</option>
                        <option value="CSQL_QUERY">CSQL_QUERY</option>
                      </select>
                    </div>

                    {attachType === 'INVESTIGATION_REPORT' && (
                      <div>
                        <label className="text-[10px] text-slate-400 block mb-1">Investigation Case</label>
                        <select
                          value={attachInvestigationId}
                          onChange={(e) => setAttachInvestigationId(e.target.value)}
                          className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-100"
                        >
                          <option value="">Select case...</option>
                          {investigationsList.map((inv) => (
                            <option key={inv.id} value={inv.id}>
                              {inv.id} — {(inv.title || '').slice(0, 26)}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    <div className={attachType === 'INVESTIGATION_REPORT' ? '' : 'sm:col-span-2'}>
                      <label className="text-[10px] text-slate-400 block mb-1">
                        {attachType === 'CSQL_QUERY' ? 'CSQL Query String' : 'Artifact ID'}
                      </label>
                      {attachType === 'INCIDENT' && incidentsList.length > 0 ? (
                        <select
                          value={attachId}
                          onChange={(e) => {
                            const incId = e.target.value;
                            setAttachId(incId);
                            const matched = incidentsList.find((x) => x.id === incId);
                            if (matched) setAttachTitle(matched.title);
                          }}
                          className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-100"
                        >
                          <option value="">Select incident...</option>
                          {incidentsList.map((inc) => (
                            <option key={inc.id} value={inc.id}>
                              {inc.id} — {(inc.title || '').slice(0, 32)}
                            </option>
                          ))}
                        </select>
                      ) : attachType === 'INVESTIGATION_REPORT' && reportsForAttach.length > 0 ? (
                        <select
                          value={attachId}
                          onChange={(e) => setAttachId(e.target.value)}
                          className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-100"
                        >
                          <option value="">Select report...</option>
                          {reportsForAttach.map((r) => (
                            <option key={r.id} value={r.id}>
                              {r.id} [{r.status}] — {r.title.slice(0, 28)}
                            </option>
                          ))}
                        </select>
                      ) : attachType === 'CSQL_QUERY' ? (
                        <input
                          type="text"
                          value={attachCsqlQuery}
                          onChange={(e) => setAttachCsqlQuery(e.target.value)}
                          placeholder='source="auth" AND severity="CRITICAL"'
                          className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-100"
                        />
                      ) : (
                        <input
                          type="text"
                          value={attachId}
                          onChange={(e) => setAttachId(e.target.value)}
                          placeholder={`Enter ${attachType} ID...`}
                          className="w-full bg-[#060a12] border border-[#1e2d47] rounded px-2 py-1 text-slate-100"
                        />
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* Message Composer */}
              {replyToMsg && (
                <div className="px-3 pt-2 flex items-center justify-between text-[10px] text-cyan-300 bg-[#080d17] border-t border-[#182235]">
                  <span className="truncate">Replying to {replyToMsg.senderName}: {replyToMsg.body.slice(0, 60)}</span>
                  <button onClick={() => setReplyToMsg(null)} className="text-slate-400 hover:text-white">×</button>
                </div>
              )}
              <div className="p-3 border-t border-[#182235] flex items-end gap-2">
                <label className="p-2 rounded border bg-[#121b2f] border-[#1e2d47] text-slate-300 hover:text-cyan-300 cursor-pointer" title="Upload sanitized file attachment">
                  <Upload className={`w-4 h-4 ${uploadingAtt ? 'animate-pulse text-cyan-400' : ''}`} />
                  <input
                    type="file"
                    className="hidden"
                    disabled={USE_MOCK_API || uploadingAtt}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) handleUploadAttachment(f);
                      e.target.value = '';
                    }}
                  />
                </label>
                <button
                  onClick={() => setAttachOpen((v) => !v)}
                  disabled={USE_MOCK_API}
                  className={`p-2 rounded border transition-colors ${
                    attachOpen
                      ? 'bg-indigo-600/80 border-indigo-500 text-white'
                      : 'bg-[#121b2f] border-[#1e2d47] text-slate-300 hover:text-cyan-300'
                  }`}
                  title="Attach internal report, incident, evidence, inventory, or CSQL query"
                >
                  <Paperclip className="w-4 h-4" />
                </button>
                <textarea
                  rows={2}
                  value={messageBody}
                  onChange={(e) => setMessageBody(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      handleSendMessage();
                    }
                  }}
                  placeholder={`Message ${getChannelDisplayName(activeChannel)} (Enter to send, Shift+Enter for newline)...`}
                  className="flex-1 bg-[#060a12] border border-[#1e2d47] rounded px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 resize-none"
                />
                <button
                  onClick={handleSendMessage}
                  disabled={USE_MOCK_API || sending || (!messageBody.trim() && !attachOpen)}
                  className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold flex items-center gap-1.5 transition-colors disabled:opacity-50"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>{sending ? 'Sending...' : 'Send'}</span>
                </button>
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center p-10 text-center text-xs text-slate-500">
              Select a Direct Message, Team Channel, or Investigation War Room on the left to collaborate internally.
            </div>
          )}
        </div>
      </div>

      {/* New Direct Message Modal */}
      <Modal
        isOpen={dmModalOpen}
        onClose={() => setDmModalOpen(false)}
        title="Start Internal Direct Message"
        subtitle="Select an authenticated CyberShark Defense team member inside your organization."
        maxWidth="md"
      >
        <div className="space-y-2 max-h-72 overflow-y-auto no-scrollbar font-mono text-xs">
          {peerUsers.length === 0 ? (
            <div className="text-slate-500 p-4 text-center">No other active team members found.</div>
          ) : (
            peerUsers.map((peer) => (
              <button
                key={peer.id}
                onClick={() => handleStartDM(peer)}
                disabled={creatingChannel}
                className="w-full text-left p-2.5 rounded bg-[#070b14] hover:bg-[#121b2f] border border-[#16223b] flex items-center justify-between transition-colors disabled:opacity-50"
              >
                <div>
                  <div className="font-bold text-slate-100">{peer.name}</div>
                  <div className="text-[10px] text-slate-400">{peer.email}</div>
                </div>
                <span className="px-2 py-0.5 rounded bg-cyan-950/60 border border-cyan-700/60 text-cyan-300 text-[10px] font-bold">
                  {peer.role}
                </span>
              </button>
            ))
          )}
        </div>
      </Modal>

      {/* New Team Channel / Investigation War Room Modal */}
      <Modal
        isOpen={teamModalOpen}
        onClose={() => setTeamModalOpen(false)}
        title="Create Internal Team Channel / War Room"
        subtitle="Restricted strictly to your organization's SOC analysts."
        maxWidth="lg"
      >
        <div className="space-y-3 font-mono text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Channel Type</label>
              <select
                value={newTeamType}
                onChange={(e) => setNewTeamType(e.target.value as any)}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              >
                <option value="TEAM">Team Channel</option>
                <option value="INVESTIGATION">Investigation War Room</option>
                <option value="DEPARTMENT">Department Channel</option>
                <option value="ANNOUNCEMENT">Announcement Broadcast</option>
              </select>
            </div>
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Channel Name</label>
              <input
                type="text"
                value={newTeamName}
                onChange={(e) => setNewTeamName(e.target.value)}
                placeholder={
                  newTeamType === 'TEAM' ? 'e.g. threat-hunt-shift-b' : 'Optional war room name'
                }
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              />
            </div>
          </div>

          {newTeamType === 'DEPARTMENT' && (
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Department Name</label>
              <input
                type="text"
                value={newTeamDepartment}
                onChange={(e) => setNewTeamDepartment(e.target.value)}
                placeholder="e.g. Incident Response"
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              />
            </div>
          )}

          {newTeamType === 'INVESTIGATION' && (
            <div>
              <label className="text-[10px] text-slate-400 block mb-1">Linked Investigation Case</label>
              <select
                value={newTeamInvestigationId}
                onChange={(e) => setNewTeamInvestigationId(e.target.value)}
                className="w-full bg-[#060a12] border border-[#1e2d47] rounded p-2 text-slate-100"
              >
                <option value="">Select investigation...</option>
                {investigationsList.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    {inv.id} — {inv.title}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div>
            <label className="text-[10px] text-slate-400 block mb-1">
              Add Org Members (Empty = All Org Analysts)
            </label>
            <div className="max-h-40 overflow-y-auto space-y-1 p-2 rounded bg-[#070b14] border border-[#16223b]">
              {peerUsers.map((peer) => {
                const checked = selectedMemberIds.includes(peer.id);
                return (
                  <label
                    key={peer.id}
                    className="flex items-center justify-between p-1.5 rounded hover:bg-[#121b2f] cursor-pointer"
                  >
                    <span className="flex items-center gap-2 text-slate-200">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setSelectedMemberIds((prev) =>
                            checked ? prev.filter((id) => id !== peer.id) : [...prev, peer.id]
                          )
                        }
                      />
                      <span>{peer.name}</span>
                    </span>
                    <span className="text-[10px] text-slate-400">{peer.role}</span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2 border-t border-[#182235]">
            <button
              onClick={() => setTeamModalOpen(false)}
              className="px-3 py-1.5 bg-[#121b2f] hover:bg-[#192642] text-slate-300 rounded"
            >
              Cancel
            </button>
            <button
              onClick={handleCreateTeamOrWarRoom}
              disabled={creatingChannel || ((newTeamType === 'TEAM' || newTeamType === 'DEPARTMENT') && !newTeamName.trim())}
              className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold disabled:opacity-50"
            >
              {creatingChannel ? 'Creating...' : 'Create Channel'}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
};
