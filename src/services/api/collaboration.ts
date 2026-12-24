import { apiClient, USE_MOCK_API } from './client';

export type RequiredReportLevel = 'L1_ANALYST' | 'L2_ANALYST' | 'L3_ANALYST' | 'SOC_MANAGER';

export type ReportStatus = 'PENDING_ALLOWANCE' | 'ALLOWED' | 'GENERATED' | 'REJECTED';

export interface InvestigationInventoryReport {
  id: string;
  orgId: string;
  investigationId: string;
  incidentId?: string | null;
  title: string;
  requestedBy: string;
  requestedByRole: string;
  requiredLevel: RequiredReportLevel;
  status: ReportStatus;
  allowedBy?: string | null;
  allowedByRole?: string | null;
  allowedAt?: string | null;
  allowanceNote?: string;
  aiProviderUsed?: string;
  historyWindowDays: number;
  reportSha256?: string;
  createdAt?: string | null;
  generatedAt?: string | null;
  inventorySnapshot?: {
    assetsCount?: number;
    assets?: Array<Record<string, any>>;
    forwardersCount?: number;
    forwarders?: Array<Record<string, any>>;
    engineConnected?: boolean;
    engineErrors?: string[];
    liveEndpointInventories?: Array<Record<string, any>>;
  };
  historySummary?: {
    windowDays?: number;
    totalOrgIncidentsScanned?: number;
    correlatedHistoricalIncidentCount?: number;
    historicalCorrelations?: Array<Record<string, any>>;
    matchedHistoricalEventsCount?: number;
    matchedHistoricalEvents?: Array<Record<string, any>>;
    recurringHosts?: string[];
    recurringIps?: string[];
    recurringUsers?: string[];
  };
  reportMarkdown?: string;
  reportJson?: Record<string, any>;
}

export interface CollaboratorUser {
  id: string;
  orgId: string;
  name: string;
  email: string;
  role: string;
  department?: string;
  status: string;
  presenceStatus?: 'ONLINE' | 'BUSY' | 'AWAY' | 'OFFLINE' | string;
}

export type ChannelType = 'DIRECT' | 'TEAM' | 'INVESTIGATION' | 'DEPARTMENT' | 'ANNOUNCEMENT';

export type SharedArtifactType =
  | 'INVESTIGATION_REPORT'
  | 'INCIDENT'
  | 'EVIDENCE'
  | 'ASSET_INVENTORY'
  | 'CSQL_QUERY';

export interface ChatMessage {
  id: string;
  channelId: string;
  orgId: string;
  senderId: string;
  senderName: string;
  senderRole: string;
  body: string;
  messageType: 'TEXT' | 'SHARED_REPORT' | 'SHARED_ARTIFACT' | 'SYSTEM';
  sharedArtifactType?: SharedArtifactType | null;
  sharedArtifactId?: string | null;
  sharedArtifactPayload?: Record<string, any>;
  replyToMessageId?: string | null;
  mentions?: string[];
  clientMessageId?: string | null;
  attachment?: {
    name?: string | null;
    mimeType?: string | null;
    sizeBytes?: number | null;
    sha256?: string | null;
    status?: 'VERIFIED' | 'QUARANTINED' | string | null;
  } | null;
  createdAt?: string | null;
}

export interface ChatChannelMember {
  userId: string;
  roleInChannel: string;
  name: string;
  email?: string | null;
  role?: string | null;
}

export interface ChatChannel {
  id: string;
  orgId: string;
  name: string;
  channelType: ChannelType;
  investigationId?: string | null;
  incidentId?: string | null;
  department?: string | null;
  announcementOnly?: boolean;
  createdBy: string;
  isPrivate: boolean;
  createdAt?: string | null;
  lastMessageAt?: string | null;
  members: ChatChannelMember[];
  unreadCount: number;
  lastMessage?: ChatMessage | null;
}

export const SOC_TIER_RANK: Record<string, number> = {
  AUDITOR: 0,
  READ_ONLY: 0,
  READ_ONLY_AUDITOR: 0,
  EMPLOYEE: 0,
  L1_ANALYST: 1,
  SOC_ANALYST_L1: 1,
  L2_ANALYST: 2,
  SOC_ANALYST_L2: 2,
  INCIDENT_RESPONDER: 2,
  THREAT_HUNTER: 2,
  DETECTION_ENGINEER: 2,
  L3_ANALYST: 3,
  SOC_LEAD: 3,
  SOC_MANAGER: 4,
  ORG_ADMIN: 5,
  SECURITY_ADMINISTRATOR: 5,
  SUPER_ADMIN: 6,
};

export function getAnalystTierRank(role?: string | null): number {
  const norm = (role || '').trim().toUpperCase().replace(/-/g, '_').replace(/\s+/g, '_');
  return SOC_TIER_RANK[norm] ?? 0;
}

export function canUserAllowReportLevel(userRole?: string | null, requiredLevel?: RequiredReportLevel): boolean {
  const callerRank = getAnalystTierRank(userRole);
  const reqRank = getAnalystTierRank(requiredLevel || 'L2_ANALYST');
  return callerRank >= 1 && callerRank >= reqRank;
}

export const investigationInventoryReportApi = {
  async listReports(investigationId: string): Promise<InvestigationInventoryReport[]> {
    if (USE_MOCK_API) return [];
    const res = await apiClient.get<InvestigationInventoryReport[]>(
      `/investigations/${encodeURIComponent(investigationId)}/inventory-reports`
    );
    return res.data;
  },

  async requestReport(
    investigationId: string,
    payload: {
      required_level: RequiredReportLevel;
      history_window_days?: number;
      allow_now?: boolean;
      title?: string;
      incident_id?: string;
      allowance_note?: string;
    }
  ): Promise<InvestigationInventoryReport> {
    if (USE_MOCK_API) {
      throw new Error('AI Inventory Reports require live CyberShark backend connectivity.');
    }
    const res = await apiClient.post<InvestigationInventoryReport>(
      `/investigations/${encodeURIComponent(investigationId)}/inventory-reports/request`,
      payload
    );
    return res.data;
  },

  async allowAndGenerate(
    investigationId: string,
    reportId: string,
    allowanceNote?: string
  ): Promise<InvestigationInventoryReport> {
    const res = await apiClient.post<InvestigationInventoryReport>(
      `/investigations/${encodeURIComponent(investigationId)}/inventory-reports/${encodeURIComponent(reportId)}/allow`,
      { allowance_note: allowanceNote || '' }
    );
    return res.data;
  },

  async rejectReport(
    investigationId: string,
    reportId: string,
    reason: string
  ): Promise<InvestigationInventoryReport> {
    const res = await apiClient.post<InvestigationInventoryReport>(
      `/investigations/${encodeURIComponent(investigationId)}/inventory-reports/${encodeURIComponent(reportId)}/reject`,
      { reason }
    );
    return res.data;
  },

  async getReport(investigationId: string, reportId: string): Promise<InvestigationInventoryReport> {
    const res = await apiClient.get<InvestigationInventoryReport>(
      `/investigations/${encodeURIComponent(investigationId)}/inventory-reports/${encodeURIComponent(reportId)}`
    );
    return res.data;
  },

  async exportReportBlob(
    investigationId: string,
    reportId: string,
    format: 'pdf' | 'json' | 'md'
  ): Promise<{ blob: Blob; filename: string; sha256?: string }> {
    const res = await apiClient.get(
      `/investigations/${encodeURIComponent(investigationId)}/inventory-reports/${encodeURIComponent(reportId)}/export`,
      {
        params: { format },
        responseType: 'blob',
      }
    );
    const sha256 = (res.headers?.['x-cybershark-report-sha256'] as string | undefined) || undefined;
    return {
      blob: res.data as Blob,
      filename: `cybershark_${reportId}.${format}`,
      sha256,
    };
  },
};

export const collaborationApi = {
  async listUsers(): Promise<CollaboratorUser[]> {
    if (USE_MOCK_API) return [];
    const res = await apiClient.get<CollaboratorUser[]>('/collaboration/users');
    return res.data;
  },

  async listChannels(): Promise<ChatChannel[]> {
    if (USE_MOCK_API) return [];
    const res = await apiClient.get<ChatChannel[]>('/collaboration/channels');
    return res.data;
  },

  async createOrOpenChannel(payload: {
    channel_type: ChannelType;
    name?: string;
    recipient_user_id?: string;
    member_user_ids?: string[];
    investigation_id?: string;
    incident_id?: string;
    department?: string;
    announcement_only?: boolean;
    is_private?: boolean;
  }): Promise<ChatChannel> {
    if (USE_MOCK_API) {
      throw new Error('SOC Chat channels require live CyberShark backend connectivity.');
    }
    const res = await apiClient.post<ChatChannel>('/collaboration/channels', payload);
    return res.data;
  },

  async getMessages(
    channelId: string,
    params?: { limit?: number; offset?: number; since?: string }
  ): Promise<{ channel: ChatChannel; messages: ChatMessage[]; total: number; hasMore: boolean }> {
    if (USE_MOCK_API) {
      throw new Error('Messages unavailable in demo mode.');
    }
    const res = await apiClient.get(`/collaboration/channels/${encodeURIComponent(channelId)}/messages`, {
      params,
    });
    return res.data;
  },

  async searchMessages(q: string, channelId?: string): Promise<{ query: string; results: ChatMessage[]; total: number }> {
    const res = await apiClient.get('/collaboration/messages/search', {
      params: { q, channel_id: channelId || undefined },
    });
    return res.data;
  },

  async sendMessage(
    channelId: string,
    payload: {
      body: string;
      message_type?: ChatMessage['messageType'];
      shared_artifact_type?: SharedArtifactType;
      shared_artifact_id?: string;
      shared_artifact_payload?: Record<string, any>;
      reply_to_message_id?: string;
      mentions?: string[];
      client_message_id?: string;
    }
  ): Promise<ChatMessage> {
    const res = await apiClient.post<ChatMessage>(
      `/collaboration/channels/${encodeURIComponent(channelId)}/messages`,
      payload
    );
    return res.data;
  },

  async uploadAttachment(channelId: string, formData: FormData): Promise<ChatMessage> {
    const res = await apiClient.post<ChatMessage>(
      `/collaboration/channels/${encodeURIComponent(channelId)}/attachments`,
      formData,
      { headers: { 'Content-Type': 'multipart/form-data' } }
    );
    return res.data;
  },

  async getPresence(): Promise<Array<{ userId: string; status: string; lastSeenAt?: string }>> {
    const res = await apiClient.get('/collaboration/presence');
    return res.data;
  },

  async updatePresence(status: 'ONLINE' | 'BUSY' | 'AWAY' | 'OFFLINE'): Promise<any> {
    const res = await apiClient.put('/collaboration/presence', { status });
    return res.data;
  },

  async getNotificationPreferences(): Promise<{ chatMentions: boolean; directMessages: boolean; warRoomAlerts: boolean; emailDigest: boolean }> {
    const res = await apiClient.get('/collaboration/notification-preferences');
    return res.data;
  },

  async updateNotificationPreferences(payload: Partial<{ chatMentions: boolean; directMessages: boolean; warRoomAlerts: boolean; emailDigest: boolean }>): Promise<any> {
    const res = await apiClient.put('/collaboration/notification-preferences', payload);
    return res.data;
  },

  async shareArtifact(payload: {
    recipient_user_ids?: string[];
    channel_ids?: string[];
    artifact_type: SharedArtifactType;
    artifact_id?: string;
    message?: string;
    payload?: Record<string, any>;
  }): Promise<{
    shared: boolean;
    artifactType: string;
    artifactId?: string | null;
    channelIds: string[];
    messages: ChatMessage[];
  }> {
    const res = await apiClient.post('/collaboration/share', {
      recipient_user_ids: payload.recipient_user_ids || [],
      channel_ids: payload.channel_ids || [],
      artifact_type: payload.artifact_type,
      artifact_id: payload.artifact_id,
      note: payload.message || '',
      payload: payload.payload,
    });
    return res.data;
  },

  async markChannelRead(channelId: string): Promise<{ channelId: string; readAt: string; unreadCount: number }> {
    if (USE_MOCK_API) return { channelId, readAt: new Date().toISOString(), unreadCount: 0 };
    const res = await apiClient.post(`/collaboration/channels/${encodeURIComponent(channelId)}/read`);
    return res.data;
  },

  async getUnreadCount(): Promise<{ totalUnread: number; byChannel: Record<string, number> }> {
    if (USE_MOCK_API) return { totalUnread: 0, byChannel: {} };
    const res = await apiClient.get('/collaboration/unread');
    return res.data;
  },
};
