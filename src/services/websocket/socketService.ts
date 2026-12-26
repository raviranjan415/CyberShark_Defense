import {
  WSConnectionStatus,
  WebSocketMessage,
  SecurityEvent,
  EventSource,
  Severity,
} from '../../types';
import { getStoredAccessToken, USE_MOCK_API, WS_URL } from '../api/client';
import { mockStateStore } from '../mock/mockStore';

type MessageCallback = (message: WebSocketMessage) => void;
type StatusCallback = (status: WSConnectionStatus) => void;

class CyberSharkWebSocketService {
  private socket: WebSocket | null = null;
  private status: WSConnectionStatus = 'OFFLINE';
  private messageSubscribers: Set<MessageCallback> = new Set();
  private statusSubscribers: Set<StatusCallback> = new Set();
  private mockIntervalId: number | null = null;
  private mockEpsIntervalId: number | null = null;
  private reconnectTimeoutId: number | null = null;
  private heartbeatIntervalId: number | null = null;
  private lastPongAt = 0;
  private reconnectAttempt = 0;
  private manuallyDisconnected = false;
  private isManuallyPaused = false;
  private activeFilter = '';

  constructor() {
    if (typeof window !== 'undefined') {
      window.addEventListener('cybershark_token_refreshed', () => {
        if (!this.manuallyDisconnected && this.socket) {
          this.reconnectWithFreshToken();
        }
      });
    }
  }

  private clearHeartbeat() {
    if (this.heartbeatIntervalId) {
      clearInterval(this.heartbeatIntervalId);
      this.heartbeatIntervalId = null;
    }
  }

  private startHeartbeat() {
    this.clearHeartbeat();
    this.lastPongAt = Date.now();
    this.heartbeatIntervalId = window.setInterval(() => {
      if (!this.socket || this.socket.readyState !== WebSocket.OPEN) return;
      // If server hasn't answered ping within 50s (2.5 intervals), force clean reconnect
      if (Date.now() - this.lastPongAt > 50000) {
        try {
          this.socket.close();
        } catch {
          // ignore
        }
        return;
      }
      try {
        this.socket.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
      } catch {
        // onclose will trigger exponential backoff reconnect
      }
    }, 20000);
  }

  private reconnectWithFreshToken() {
    if (this.socket) {
      try {
        this.socket.close();
      } catch {
        // ignore
      }
      this.socket = null;
    }
    this.reconnectAttempt = 0;
    this.setStatus('OFFLINE');
    this.connect();
  }

  public connect() {
    this.manuallyDisconnected = false;
    if (this.status === 'LIVE' || this.status === 'CONNECTING') return;

    this.setStatus('CONNECTING');

    if (USE_MOCK_API) {
      setTimeout(() => {
        this.setStatus('LIVE');
        this.startMockStream();
      }, 800);
      return;
    }

    try {
      const token = getStoredAccessToken();
      if (!token) {
        this.setStatus('OFFLINE');
        return;
      }
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const fullWsUrl = WS_URL.startsWith('ws') ? WS_URL : `${protocol}//${window.location.host}${WS_URL}`;
      const ws = new WebSocket(fullWsUrl, ['cybershark', 'bearer.' + token]);
      this.socket = ws;

      this.socket.onopen = () => {
        this.reconnectAttempt = 0;
        this.setStatus('LIVE');
        this.startHeartbeat();
        if (this.activeFilter) {
          this.sendFilter(this.activeFilter);
        }
      };

      this.socket.onmessage = (event) => {
        try {
          const raw = JSON.parse(event.data) as { type?: string };
          if (raw.type === 'pong') {
            this.lastPongAt = Date.now();
            return;
          }
          if (raw.type === 'permissions_updated') {
            const payload = (raw as { payload?: { effective?: string[] } }).payload;
            if (payload?.effective && !payload.effective.includes('VIEW_EVENTS')) {
              this.activeFilter = '';
              this.sendFilter('');
            }
            window.dispatchEvent(new CustomEvent('cybershark:permission_sync_required', { detail: payload }));
          }
          this.notifySubscribers(raw as WebSocketMessage);
        } catch (e) {
          console.error('Failed to parse WebSocket message', e);
        }
      };

      this.socket.onerror = () => {
        this.setStatus('RECONNECTING');
      };

      this.socket.onclose = () => {
        if (this.socket !== ws) return;
        this.clearHeartbeat();
        this.socket = null;
        if (this.manuallyDisconnected) {
          this.setStatus('OFFLINE');
          return;
        }
        this.setStatus('RECONNECTING');
        this.scheduleReconnect();
      };
    } catch {
      this.clearHeartbeat();
      this.setStatus('OFFLINE');
      this.scheduleReconnect();
    }
  }

  public disconnect() {
    this.manuallyDisconnected = true;
    this.stopMockStream();
    this.clearHeartbeat();
    if (this.reconnectTimeoutId) {
      clearTimeout(this.reconnectTimeoutId);
      this.reconnectTimeoutId = null;
    }
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
    this.setStatus('OFFLINE');
  }

  public subscribeMessage(callback: MessageCallback): () => void {
    this.messageSubscribers.add(callback);
    return () => this.messageSubscribers.delete(callback);
  }

  public subscribeStatus(callback: StatusCallback): () => void {
    this.statusSubscribers.add(callback);
    callback(this.status);
    return () => this.statusSubscribers.delete(callback);
  }

  public getStatus(): WSConnectionStatus {
    return this.status;
  }

  public setPaused(paused: boolean) {
    this.isManuallyPaused = paused;
  }

  public isPaused(): boolean {
    return this.isManuallyPaused;
  }

  public sendFilter(filter: string) {
    this.activeFilter = filter.trim();
    if (this.socket && this.socket.readyState === WebSocket.OPEN) {
      try {
        this.socket.send(
          JSON.stringify({
            type: 'subscribe_filter',
            filter: this.activeFilter,
          }),
        );
      } catch {
        // ignore transient send error
      }
    }
  }

  private setStatus(newStatus: WSConnectionStatus) {
    this.status = newStatus;
    this.statusSubscribers.forEach((cb) => cb(newStatus));
  }

  private scheduleReconnect() {
    if (this.reconnectTimeoutId || this.manuallyDisconnected) return;
    const baseDelay = Math.min(30000, 1000 * Math.pow(2, Math.min(this.reconnectAttempt, 5)));
    const jitter = Math.floor(Math.random() * 500);
    this.reconnectAttempt += 1;
    this.reconnectTimeoutId = window.setTimeout(() => {
      this.reconnectTimeoutId = null;
      if (!this.manuallyDisconnected && this.status !== 'LIVE') {
        this.connect();
      }
    }, baseDelay + jitter);
  }

  private notifySubscribers(message: WebSocketMessage) {
    this.messageSubscribers.forEach((cb) => cb(message));
  }

  // Realistic mock event generator
  private startMockStream() {
    this.stopMockStream();

    const SOURCES: EventSource[] = ['Windows', 'EDR', 'Linux/Syslog', 'Cloud', 'Firewall/IDS', 'Application'];
    const EVENT_TYPES = [
      { type: 'TLS Handshake Completed', severity: 'info' as Severity, weight: 35 },
      { type: 'DNS Query Response', severity: 'info' as Severity, weight: 30 },
      { type: 'SSH Session Authenticated', severity: 'low' as Severity, weight: 15 },
      { type: 'Database Query Benchmark', severity: 'low' as Severity, weight: 10 },
      { type: 'Failed Login (Brute Force Anomaly)', severity: 'critical' as Severity, weight: 2 },
      { type: 'Port Scan Sweep Detected', severity: 'high' as Severity, weight: 3 },
      { type: 'Suspicious PowerShell Execution', severity: 'critical' as Severity, weight: 1 },
      { type: 'Outbound Unknown Port Connection', severity: 'medium' as Severity, weight: 4 },
    ];
    const HOSTS = ['WEB-SRV-01', 'DESKTOP-001', 'DB-PRIMARY-02', 'FW-GATEWAY-EDGE', 'AWS-EKS-PROD-NODE1', 'HQ-FILE-01'];
    const USERS = ['SYSTEM', 'administrator', 'm.chen_fin', 'app_backend_user', 'sarah.vance', 'ANONYMOUS'];

    // Periodic event dispatching (every 1.8 seconds)
    this.mockIntervalId = window.setInterval(() => {
      if (this.status !== 'LIVE' || this.isManuallyPaused) return;

      // Select weighted event
      const rand = Math.random() * 100;
      let cum = 0;
      let chosen = EVENT_TYPES[0];
      for (const item of EVENT_TYPES) {
        cum += item.weight;
        if (rand <= cum) {
          chosen = item;
          break;
        }
      }

      const host = HOSTS[Math.floor(Math.random() * HOSTS.length)];
      const user = USERS[Math.floor(Math.random() * USERS.length)];
      const source = SOURCES[Math.floor(Math.random() * SOURCES.length)];
      const idNum = Math.floor(90000 + Math.random() * 9999);

      const newEvent: SecurityEvent = {
        id: `EVT-${idNum}`,
        timestamp: new Date().toISOString(),
        source,
        eventType: chosen.type,
        severity: chosen.severity,
        host,
        user,
        sourceIp: chosen.severity === 'critical' ? '198.51.100.24' : `10.10.${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 250)}`,
        destinationIp: host === 'WEB-SRV-01' ? '10.10.2.45' : '10.10.4.112',
        destinationPort: chosen.severity === 'critical' ? 443 : 80,
        protocol: 'TCP',
        status: chosen.severity === 'critical' ? 'flagged' : 'processed',
        rawLog: `${source.toUpperCase()}: event="${chosen.type}" host=${host} user=${user} status=ok`,
      };

      mockStateStore.addEvent(newEvent);

      this.notifySubscribers({
        type: 'new_event',
        timestamp: newEvent.timestamp,
        payload: { event: newEvent },
      });
    }, 1800);

    // EPS Pulse and connector lag micro-adjustments
    this.mockEpsIntervalId = window.setInterval(() => {
      if (this.status !== 'LIVE') return;
      const baseEps = 31327;
      const variance = Math.floor(Math.sin(Date.now() / 5000) * 1200 + (Math.random() * 300 - 150));
      const currentEps = Math.max(28000, baseEps + variance);

      this.notifySubscribers({
        type: 'eps_pulse',
        timestamp: new Date().toISOString(),
        payload: { eps: currentEps },
      });
    }, 2000);
  }

  private stopMockStream() {
    if (this.mockIntervalId) {
      clearInterval(this.mockIntervalId);
      this.mockIntervalId = null;
    }
    if (this.mockEpsIntervalId) {
      clearInterval(this.mockEpsIntervalId);
      this.mockEpsIntervalId = null;
    }
  }
}

export const socketService = new CyberSharkWebSocketService();
