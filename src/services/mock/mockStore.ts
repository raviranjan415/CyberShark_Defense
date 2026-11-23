import {
  User,
  SecurityEvent,
  Incident,
  Asset,
  Vulnerability,
  ThreatIndicator,
  EvidenceItem,
  SOARActionRequest,
  Playbook,
  PolicyRule,
  PolicySimulationScenario,
  AuditEntry,
  ReportItem,
  ConnectorHealth,
  DashboardMetrics,
  NotificationItem,
  AIInvestigationReport,
  AISearchInterpretation,
} from '../../types';
import {
  MOCK_USERS,
  MOCK_CONNECTORS,
  MOCK_ASSETS,
  MOCK_VULNERABILITIES,
  MOCK_EVIDENCE,
  MOCK_INCIDENTS,
  MOCK_THREATS,
  MOCK_EVIDENCE_GRAPH,
  MOCK_SOAR_ACTIONS,
  MOCK_PLAYBOOKS,
  MOCK_POLICIES,
  MOCK_SIMULATION_SCENARIO,
  MOCK_AUDIT_LOGS,
  MOCK_REPORTS,
  MOCK_NOTIFICATIONS,
  MOCK_INITIAL_EVENTS,
  MOCK_DASHBOARD_METRICS,
} from '../../mocks/mockData';
import { SAMPLE_MITRE_TECHNIQUES } from '../../utils/mitre';

// In-Memory Mutable State Store for Mock API Mode
class MockStateStore {
  users: User[] = [...MOCK_USERS];
  connectors: ConnectorHealth[] = [...MOCK_CONNECTORS];
  assets: Asset[] = [...MOCK_ASSETS];
  vulnerabilities: Vulnerability[] = [...MOCK_VULNERABILITIES];
  evidence: EvidenceItem[] = [...MOCK_EVIDENCE];
  incidents: Incident[] = [...MOCK_INCIDENTS];
  threats: ThreatIndicator[] = [...MOCK_THREATS];
  soarActions: SOARActionRequest[] = [...MOCK_SOAR_ACTIONS];
  playbooks: Playbook[] = [...MOCK_PLAYBOOKS];
  policies: PolicyRule[] = [...MOCK_POLICIES];
  simulationScenarios: PolicySimulationScenario[] = [{ ...MOCK_SIMULATION_SCENARIO }];
  auditLogs: AuditEntry[] = [...MOCK_AUDIT_LOGS];
  reports: ReportItem[] = [...MOCK_REPORTS];
  notifications: NotificationItem[] = [...MOCK_NOTIFICATIONS];
  events: SecurityEvent[] = [...MOCK_INITIAL_EVENTS];
  metrics: DashboardMetrics = { ...MOCK_DASHBOARD_METRICS };
  mitreTechniques = [...SAMPLE_MITRE_TECHNIQUES];

  // Helper methods
  addEvent(event: SecurityEvent) {
    this.events.unshift(event);
    if (this.events.length > 500) {
      this.events.pop(); // keep memory bounded
    }
    this.metrics.totalEvents += 1;
  }

  addNotification(notif: NotificationItem) {
    this.notifications.unshift(notif);
  }

  approveSoarAction(actionId: string, approverName: string): SOARActionRequest | null {
    const action = this.soarActions.find(a => a.id === actionId);
    if (!action) return null;

    action.approvalStatus = 'APPROVED';
    action.approvedBy = approverName;
    action.executedAt = new Date().toISOString();
    action.verificationDetails = 'Kernel policy applied; isolation verified via synthetic ping test.';
    action.auditHash = `sha256:e9a041f${Math.random().toString(16).substring(2, 10)}88aa4411`;

    // Also update asset status if endpoint isolation
    if (action.actionType === 'ISOLATE_ENDPOINT') {
      const asset = this.assets.find(a => action.targetEntity.includes(a.hostname));
      if (asset) {
        asset.status = 'ISOLATED';
      }
    }

    // Add immutable audit log
    const auditEntry: AuditEntry = {
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: approverName,
      actorRole: 'L3_ANALYST',
      action: 'SOAR_ACTION_APPROVED_AND_EXECUTED',
      entityType: 'SOARActionRequest',
      entityId: action.id,
      evidenceId: action.supportingEvidenceIds[0] || 'EV-10241',
      hashSha256: action.auditHash,
      status: 'VERIFIED',
      metadata: {
        target: action.targetEntity,
        policy: action.policyRule,
      },
    };
    this.auditLogs.unshift(auditEntry);

    // Decrement pending approvals
    this.metrics.pendingApprovals = Math.max(0, this.metrics.pendingApprovals - 1);

    return action;
  }

  rejectSoarAction(actionId: string, rejectorName: string): SOARActionRequest | null {
    const action = this.soarActions.find(a => a.id === actionId);
    if (!action) return null;
    action.approvalStatus = 'REJECTED';
    this.metrics.pendingApprovals = Math.max(0, this.metrics.pendingApprovals - 1);

    const auditEntry: AuditEntry = {
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: rejectorName,
      actorRole: 'SOC_SUPERVISOR',
      action: 'SOAR_ACTION_REJECTED',
      entityType: 'SOARActionRequest',
      entityId: action.id,
      evidenceId: action.supportingEvidenceIds[0] || 'EV-10241',
      hashSha256: `sha256:rej${Math.random().toString(16).substring(2, 10)}`,
      status: 'VERIFIED',
    };
    this.auditLogs.unshift(auditEntry);
    return action;
  }

  generateAIInvestigation(query: string): AIInvestigationReport {
    const lowerQuery = query.toLowerCase();

    if (lowerQuery.includes('incident') || lowerQuery.includes('today') || lowerQuery.includes('summarize')) {
      return {
        id: `AI-REP-${Date.now()}`,
        query,
        timestamp: new Date().toISOString(),
        verdict: 'CRITICAL_THREAT',
        confidence: 94,
        summary: 'Active multi-stage lateral movement sequence correlated across WEB-SRV-01 and DESKTOP-001 with confirmed C2 beaconing to sync-update-telemetry.org (198.51.100.24). Stolen Kerberos ticket and unpatched CVE-2024-38077 actively leveraged.',
        evidenceCoverage: 87,
        sourceReliability: 94,
        freshness: 96,
        crossSourceAgreement: 91,
        findings: [
          '7 failed RDP brute-force attempts from external IP 198.51.100.24 on WEB-SRV-01.',
          'Port scan targeting internal database subnet 10.10.4.0/24.',
          'Compromised credential login (administrator) from DESKTOP-001 (10.10.4.112).',
          'Obfuscated Base64 PowerShell execution spawning memory-resident stager.',
          'Periodic 60s TLS beaconing to known threat actor domain sync-update-telemetry.org.',
        ],
        evidenceIds: ['EV-10234', 'EV-10235', 'EV-10241', 'EV-10242'],
        relatedAssetIds: ['AST-001', 'AST-002'],
        relatedIncidentIds: ['INC-00124'],
        mitreTechniques: ['T1078.002', 'T1059.001', 'T1046', 'T1071.001'],
        recommendations: [
          {
            id: 'REC-01',
            title: 'Isolate Host DESKTOP-001 Immediately',
            priority: 'IMMEDIATE',
            description: 'Trigger EDR kernel isolation to sever C2 beaconing while preserving telemetry.',
            actionablePlaybookId: 'PB-002',
            blastRadius: '1 Workstation Endpoint (Finance VLAN)',
          },
          {
            id: 'REC-02',
            title: 'Revoke Domain Admin Kerberos Ticket & Reset Password',
            priority: 'IMMEDIATE',
            description: 'Invalidate all active TGTs across domain controllers and enforce FIDO2 MFA challenge.',
            actionablePlaybookId: 'PB-001',
            blastRadius: 'User administrator session state',
          },
          {
            id: 'REC-03',
            title: 'Apply Critical Security Update KB5040442 on WEB-SRV-01',
            priority: 'HIGH',
            description: 'Remediate CVE-2024-38077 Remote Desktop Licensing heap overflow vulnerability.',
            blastRadius: 'WEB-SRV-01 (Planned Maintenance Window)',
          },
        ],
      };
    }

    if (lowerQuery.includes('asset') || lowerQuery.includes('web-srv-01') || lowerQuery.includes('desktop-001')) {
      return {
        id: `AI-REP-${Date.now()}`,
        query,
        timestamp: new Date().toISOString(),
        verdict: 'HIGH_RISK',
        confidence: 92,
        summary: 'Target host exhibits elevated risk score (92/100) due to internet exposure on Port 3389, presence of unpatched CVE-2024-38077 with public exploit PoC, and correlated lateral movement telemetry.',
        evidenceCoverage: 91,
        sourceReliability: 96,
        freshness: 98,
        crossSourceAgreement: 93,
        findings: [
          'Exposed RDP port 3389 to DMZ ingress zone.',
          'Critical vulnerability CVE-2024-38077 unpatched since 2026-08-15.',
          'Multiple anomalous authentication attempts recorded from external C2 relay.',
        ],
        evidenceIds: ['EV-10234', 'EV-10250'],
        relatedAssetIds: ['AST-001'],
        relatedIncidentIds: ['INC-00124', 'INC-00125'],
        mitreTechniques: ['T1068', 'T1021.001'],
        recommendations: [
          {
            id: 'REC-01',
            title: 'Restrict Port 3389 via Boundary Firewall Rule',
            priority: 'IMMEDIATE',
            description: 'Enforce VPN-only ingress for Remote Desktop access.',
            blastRadius: 'External RDP connections',
          },
        ],
      };
    }

    // Default structured investigation answer with strict evidence grounding
    return {
      id: `AI-REP-${Date.now()}`,
      query,
      timestamp: new Date().toISOString(),
      verdict: 'SUSPICIOUS_ANOMALY',
      confidence: 88,
      summary: `CyberShark AI analyzed recent telemetry for query: "${query}". Cross-source correlation identified active indicators of compromise associated with APEX-SHARK espionage activity.`,
      evidenceCoverage: 85,
      sourceReliability: 92,
      freshness: 95,
      crossSourceAgreement: 89,
      findings: [
        'Correlated 4 independent evidence artifacts across EDR, Windows Event Logs, and Network Flow.',
        'High cryptographic integrity verified across all evidentiary chains (100% SHA-256 validation).',
        'No telemetry tampering detected across logging pipelines.',
      ],
      evidenceIds: ['EV-10234', 'EV-10241'],
      relatedAssetIds: ['AST-001', 'AST-002'],
      relatedIncidentIds: ['INC-00124'],
      mitreTechniques: ['T1078.002', 'T1059.001'],
      recommendations: [
        {
          id: 'REC-01',
          title: 'Review Associated Evidence in Evidence Explorer',
          priority: 'HIGH',
          description: 'Inspect cryptographic provenance and cross-source matches in EV-10234 and EV-10241.',
          blastRadius: 'Read-only analyst investigation',
        },
      ],
    };
  }

  performAISearch(query: string): AISearchInterpretation {
    const q = query.toLowerCase().trim();
    const extracted: Array<{ type: string; value: string }> = [];

    // Entity regex matchers
    const ipMatch = query.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    if (ipMatch) extracted.push({ type: 'IP_ADDRESS', value: ipMatch[0] });

    const cveMatch = query.match(/CVE-\d{4}-\d{4,7}/i);
    if (cveMatch) extracted.push({ type: 'CVE_ID', value: cveMatch[0].toUpperCase() });

    const incMatch = query.match(/INC-\d{5}/i);
    if (incMatch) extracted.push({ type: 'INCIDENT_ID', value: incMatch[0].toUpperCase() });

    const evMatch = query.match(/EV-\d{5}/i);
    if (evMatch) extracted.push({ type: 'EVIDENCE_ID', value: evMatch[0].toUpperCase() });

    const results = [];

    // Filter assets
    for (const asset of this.assets) {
      if (asset.hostname.toLowerCase().includes(q) || asset.ip.includes(q) || (q.includes('risk') && asset.riskScore > 80)) {
        results.push({
          id: asset.id,
          type: 'ASSET' as const,
          title: asset.hostname,
          subtitle: `${asset.ip} • Risk Score: ${asset.riskScore}/100 • ${asset.location}`,
          severity: asset.riskScore > 80 ? ('critical' as const) : ('medium' as const),
          linkUrl: `/assets/${asset.id}`,
          matchField: 'Hostname / IP',
        });
      }
    }

    // Filter incidents
    for (const inc of this.incidents) {
      if (inc.id.toLowerCase().includes(q) || inc.title.toLowerCase().includes(q) || inc.attackerIps.some(ip => ip.includes(q))) {
        results.push({
          id: inc.id,
          type: 'INCIDENT' as const,
          title: `${inc.id}: ${inc.title}`,
          subtitle: `Severity: ${inc.severity.toUpperCase()} • Confidence: ${inc.confidence}% • Status: ${inc.status}`,
          severity: inc.severity,
          confidence: inc.confidence,
          linkUrl: `/incidents/${inc.id}`,
          matchField: 'Title / Threat IP',
        });
      }
    }

    // Filter evidence
    for (const ev of this.evidence) {
      if (ev.id.toLowerCase().includes(q) || ev.summary.toLowerCase().includes(q) || ev.sourceIdentity.toLowerCase().includes(q)) {
        results.push({
          id: ev.id,
          type: 'EVIDENCE' as const,
          title: `${ev.id} (${ev.sourceType})`,
          subtitle: `Trust Score: ${ev.trustScore}/100 • Integrity: Verified • ${ev.spatialScope}`,
          severity: ev.trustScore > 90 ? ('low' as const) : ('high' as const),
          linkUrl: `/evidence/${ev.id}`,
          matchField: 'Summary / Source',
        });
      }
    }

    // Filter threats
    for (const thr of this.threats) {
      if (thr.value.toLowerCase().includes(q) || thr.name.toLowerCase().includes(q)) {
        results.push({
          id: thr.id,
          type: 'THREAT' as const,
          title: thr.name,
          subtitle: `${thr.type}: ${thr.value} • Confidence: ${thr.confidence}%`,
          severity: thr.severity,
          confidence: thr.confidence,
          linkUrl: `/threat-intelligence/${thr.id}`,
          matchField: 'Indicator Value',
        });
      }
    }

    return {
      query,
      interpretedIntent: extracted.length > 0
        ? `Targeted entity lookup across security domains with parameters [${extracted.map(e => `${e.type}=${e.value}`).join(', ')}]`
        : `Natural language semantic query correlation across incidents, assets, vulnerabilities, and telemetry`,
      extractedEntities: extracted,
      confidence: 96,
      evidenceGroundingIds: ['EV-10234', 'EV-10241'],
      results: results.slice(0, 15),
    };
  }
}

export const mockStateStore = new MockStateStore();
