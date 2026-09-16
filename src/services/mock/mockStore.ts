import {
  User,
  Permission,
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
import { clearFailedLoginAttempts } from '../../utils/security';

export const PERSISTENT_USERS_STORAGE_KEY = 'csds_mock_persistent_users_v2';
export const PERSISTENT_PASSWORDS_STORAGE_KEY = 'csds_mock_persistent_passwords_v2';

export const INITIAL_PASSWORDS: Record<string, string> = {
  // Super Admin
  'csds-admin1011': '@lpucap1970',
  'csds-admin1011@cybershark.defense': '@lpucap1970',
  'admin': '@lpucap1970',
  'admin@cybershark.defense': '@lpucap1970',

  // USR-002 (L3 Analyst)
  'usr-002': 'SecOps2026!L3',
  'liam.vance@cybershark.defense': 'SecOps2026!L3',
  'marcus.vance@cybershark.defense': 'SecOps2026!L3',

  // USR-003 (L2 Analyst)
  'usr-003': 'SecOps2026!L2',
  'sophia.miller@cybershark.defense': 'SecOps2026!L2',
  'sarah.chen@cybershark.defense': 'SecOps2026!L2',

  // USR-004 (L1 Analyst)
  'usr-004': 'SecOps2026!L1',
  'lucas.bennett@cybershark.defense': 'SecOps2026!L1',
  'alex.rivera@cybershark.defense': 'SecOps2026!L1',

  // USR-005 (Auditor)
  'usr-005': 'Auditor2026!',
  'olivia.parker@cybershark.defense': 'Auditor2026!',
  'elena.rostova@cybershark.defense': 'Auditor2026!',

  // USR-006 (Employee)
  'usr-006': 'Employee2026!',
  'noah.martinez@cybershark.defense': 'Employee2026!',
  'david.kim@cybershark.defense': 'Employee2026!',
};

export interface DemoAccountInfo {
  id: string;
  name: string;
  email: string;
  role: string;
  roleLabel: string;
  defaultPassword: string;
}

export const DEMO_ACCOUNTS: DemoAccountInfo[] = [
  { id: 'CSDS-ADMIN1011', name: 'CSDS Super Administrator', email: 'CSDS-ADMIN1011@cybershark.defense', role: 'SUPER_ADMIN', roleLabel: 'Super Admin', defaultPassword: '@lpucap1970' },
  { id: 'USR-002', name: 'Liam Vance', email: 'liam.vance@cybershark.defense', role: 'L3_ANALYST', roleLabel: 'L3 Analyst', defaultPassword: 'SecOps2026!L3' },
  { id: 'USR-003', name: 'Sophia Miller', email: 'sophia.miller@cybershark.defense', role: 'L2_ANALYST', roleLabel: 'L2 Analyst', defaultPassword: 'SecOps2026!L2' },
  { id: 'USR-004', name: 'Lucas Bennett', email: 'lucas.bennett@cybershark.defense', role: 'L1_ANALYST', roleLabel: 'L1 Analyst', defaultPassword: 'SecOps2026!L1' },
  { id: 'USR-005', name: 'Olivia Parker', email: 'olivia.parker@cybershark.defense', role: 'AUDITOR', roleLabel: 'Auditor', defaultPassword: 'Auditor2026!' },
  { id: 'USR-006', name: 'Noah Martinez', email: 'noah.martinez@cybershark.defense', role: 'EMPLOYEE', roleLabel: 'Employee', defaultPassword: 'Employee2026!' },
];

function getStorage(): Storage | null {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  if (typeof localStorage !== 'undefined') {
    return localStorage;
  }
  return null;
}

export const PERSISTENT_RBAC_MATRIX_STORAGE_KEY = 'csds_mock_persistent_rbac_matrix_v2';

export interface RBACMatrixRow {
  key: Permission;
  label: string;
  l1: boolean;
  l2: boolean;
  l3: boolean;
  auditor: boolean;
  employee: boolean;
  admin: boolean;
}

export const DEFAULT_RBAC_MATRIX: RBACMatrixRow[] = [
  { key: 'VIEW_ALERTS', label: 'View Alerts & Live Telemetry', l1: true, l2: true, l3: true, auditor: false, employee: true, admin: true },
  { key: 'VIEW_LOGS', label: 'Query Historical Logs Explorer', l1: true, l2: true, l3: true, auditor: true, employee: false, admin: true },
  { key: 'BASIC_AI_QUERY', label: 'Execute AI Search & Basic Investigation', l1: true, l2: true, l3: true, auditor: false, employee: false, admin: true },
  { key: 'INVESTIGATE_INCIDENTS', label: 'Perform Deep Incident Triage', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
  { key: 'ASSIGN_INCIDENTS', label: 'Assign & Reassign Security Incidents', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
  { key: 'THREAT_HUNTING', label: 'Advanced Threat Hunting & IOC Ingestion', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
  { key: 'SOAR_EXECUTE_ACTION', label: 'Execute Containment & SOAR Playbooks', l1: false, l2: false, l3: true, auditor: false, employee: false, admin: true },
  { key: 'SOAR_APPROVE_ACTION', label: 'Dual-Custody SOAR Response Sign-off', l1: false, l2: false, l3: true, auditor: false, employee: false, admin: true },
  { key: 'VIEW_AUDIT', label: 'Inspect SHA-256 Ledger & Forensic Graph', l1: false, l2: false, l3: true, auditor: true, employee: false, admin: true },
  { key: 'VIEW_PROVENANCE', label: 'Verify Cryptographic Asset Provenance', l1: false, l2: true, l3: true, auditor: true, employee: false, admin: true },
  { key: 'GENERATE_REPORTS', label: 'Export Executive SOC & Compliance Briefs', l1: false, l2: false, l3: true, auditor: true, employee: false, admin: true },
  { key: 'MANAGE_USERS', label: 'Provision Users & Reset Credentials', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
  { key: 'MANAGE_POLICIES', label: 'Create & Modify Zero-Trust Policies', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
  { key: 'MANAGE_SETTINGS', label: 'Configure Global Platform Parameters', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
  { key: 'MANAGE_CONNECTORS', label: 'Ingest SIEM / EDR Stream Connectors', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
];

export function loadStoredRBACMatrix(): RBACMatrixRow[] {
  try {
    const storage = getStorage();
    if (storage) {
      const raw = storage.getItem(PERSISTENT_RBAC_MATRIX_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) {
          return parsed;
        }
      }
    }
  } catch (e) {
    console.error('Failed to parse persistent RBAC matrix from localStorage', e);
  }
  return DEFAULT_RBAC_MATRIX;
}

export function savePersistentRBACMatrix(matrix: RBACMatrixRow[]) {
  try {
    const storage = getStorage();
    if (storage) {
      storage.setItem(PERSISTENT_RBAC_MATRIX_STORAGE_KEY, JSON.stringify(matrix));
    }
  } catch (e) {
    console.error('Failed to save persistent RBAC matrix', e);
  }
}

export function loadStoredUsers(): User[] {
  try {
    const storage = getStorage();
    if (storage) {
      const raw = storage.getItem(PERSISTENT_USERS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) {
          return parsed;
        }
      }
    }
  } catch (e) {
    console.error('Failed to parse persistent users from localStorage', e);
  }
  return [...MOCK_USERS];
}

export function loadStoredPasswords(): Record<string, string> {
  try {
    const storage = getStorage();
    if (storage) {
      const raw = storage.getItem(PERSISTENT_PASSWORDS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (typeof parsed === 'object' && parsed !== null) {
          return { ...INITIAL_PASSWORDS, ...parsed };
        }
      }
    }
  } catch (e) {
    console.error('Failed to parse persistent passwords from localStorage', e);
  }
  return { ...INITIAL_PASSWORDS };
}

// In-Memory Mutable State Store with Permanent Storage Synchronization for Mock API Mode
class MockStateStore {
  users: User[] = loadStoredUsers();
  userPasswords: Record<string, string> = loadStoredPasswords();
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

  savePersistentUsers() {
    try {
      const storage = getStorage();
      if (storage) {
        storage.setItem(PERSISTENT_USERS_STORAGE_KEY, JSON.stringify(this.users));
      }
    } catch (e) {
      console.error('Failed to save persistent users', e);
    }
  }

  savePersistentPasswords() {
    try {
      const storage = getStorage();
      if (storage) {
        storage.setItem(PERSISTENT_PASSWORDS_STORAGE_KEY, JSON.stringify(this.userPasswords));
      }
    } catch (e) {
      console.error('Failed to save persistent passwords', e);
    }
  }

  getUserPassword(identifier: string): string | undefined {
    const norm = identifier.trim().toLowerCase();
    this.userPasswords = loadStoredPasswords();
    this.users = loadStoredUsers();

    if (this.userPasswords[norm]) return this.userPasswords[norm];

    const matchedUser = this.users.find(
      (u) =>
        u.id.toLowerCase() === norm ||
        u.email.toLowerCase() === norm ||
        u.name.toLowerCase() === norm
    );
    if (matchedUser) {
      const idKey = matchedUser.id.toLowerCase();
      const emailKey = matchedUser.email.toLowerCase();
      const nameKey = matchedUser.name.toLowerCase();
      if (this.userPasswords[idKey]) return this.userPasswords[idKey];
      if (this.userPasswords[emailKey]) return this.userPasswords[emailKey];
      if (this.userPasswords[nameKey]) return this.userPasswords[nameKey];
    }
    return undefined;
  }

  adminCreateUser(
    adminUser: User,
    userData: { id?: string; name: string; email: string; role: any; department: string; permissions?: any[] },
    initialPassword: string
  ): User {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator has user provisioning authority.');
    }

    this.users = loadStoredUsers();
    this.userPasswords = loadStoredPasswords();

    const userId = userData.id || `USR-${(this.users.length + 1).toString().padStart(3, '0')}`;
    const newUser: User = {
      id: userId,
      name: userData.name.trim(),
      email: userData.email.trim(),
      role: userData.role || 'L1_ANALYST',
      department: userData.department?.trim() || 'SOC Operations',
      lastLogin: new Date().toISOString(),
      status: 'ACTIVE',
      permissions: userData.permissions || ['VIEW_ALERTS', 'VIEW_LOGS', 'BASIC_AI_QUERY'],
    };

    this.users.push(newUser);
    this.userPasswords[newUser.id.toLowerCase()] = initialPassword;
    this.userPasswords[newUser.email.toLowerCase()] = initialPassword;
    this.userPasswords[newUser.name.toLowerCase()] = initialPassword;
    this.savePersistentUsers();
    this.savePersistentPasswords();

    // Record immutable audit entry
    this.auditLogs.unshift({
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: adminUser.name,
      actorRole: adminUser.role,
      action: `ADMIN_PROVISIONED_USER_${newUser.id}`,
      entityType: 'UserAccount',
      entityId: newUser.id,
      evidenceId: 'EV-10234',
      hashSha256: `sha256:usr_prov_${Date.now()}`,
      status: 'VERIFIED',
      metadata: { role: newUser.role, email: newUser.email },
    });

    return newUser;
  }

  adminUpdateUser(adminUser: User, targetUserId: string, updates: Partial<User>): User {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator has permission to update employee names and identities.');
    }

    this.users = loadStoredUsers();
    this.userPasswords = loadStoredPasswords();

    const targetNorm = targetUserId.trim().toLowerCase();
    const user = this.users.find(
      (u) =>
        u.id.toLowerCase() === targetNorm ||
        u.email.toLowerCase() === targetNorm ||
        u.name.toLowerCase() === targetNorm
    );
    if (!user) {
      throw new Error(`User with ID "${targetUserId}" not found.`);
    }

    const previousName = user.name;
    const previousEmail = user.email;

    // Preserve password across name and email changes
    const currentPwd =
      this.userPasswords[user.id.toLowerCase()] ||
      this.userPasswords[user.email.toLowerCase()] ||
      this.userPasswords[user.name.toLowerCase()];

    if (updates.name) {
      const newName = updates.name.trim();
      if (currentPwd) {
        this.userPasswords[newName.toLowerCase()] = currentPwd;
      }
      user.name = newName;
    }

    if (updates.email) {
      const oldEmailNorm = user.email.toLowerCase();
      const newEmailNorm = updates.email.trim().toLowerCase();
      if (oldEmailNorm !== newEmailNorm) {
        if (currentPwd) {
          this.userPasswords[newEmailNorm] = currentPwd;
        }
        user.email = updates.email.trim();
      }
    }

    if (updates.department) user.department = updates.department.trim();
    if (updates.role) user.role = updates.role;
    if (updates.status) user.status = updates.status;
    if (updates.permissions) user.permissions = [...updates.permissions];

    this.savePersistentUsers();
    this.savePersistentPasswords();

    // Record immutable audit entry
    this.auditLogs.unshift({
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: adminUser.name,
      actorRole: adminUser.role,
      action: `ADMIN_UPDATED_USER_IDENTITY_${user.id}`,
      entityType: 'UserAccount',
      entityId: user.id,
      evidenceId: 'EV-10234',
      hashSha256: `sha256:usr_update_${Date.now()}`,
      status: 'VERIFIED',
      metadata: {
        previousName,
        newName: user.name,
        previousEmail,
        newEmail: user.email,
        updatedBy: adminUser.name,
      },
    });

    return user;
  }

  adminDeleteUser(adminUser: User, targetUserId: string): boolean {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator can delete or deactivate user identities.');
    }
    if (targetUserId === 'CSDS-ADMIN1011') {
      throw new Error('Security Violation: Primary Root Administrator cannot be removed.');
    }

    this.users = loadStoredUsers();
    this.userPasswords = loadStoredPasswords();

    const targetNorm = targetUserId.trim().toLowerCase();
    const index = this.users.findIndex(
      (u) =>
        u.id.toLowerCase() === targetNorm ||
        u.email.toLowerCase() === targetNorm ||
        u.name.toLowerCase() === targetNorm
    );
    if (index === -1) return false;

    const removed = this.users.splice(index, 1)[0];
    delete this.userPasswords[removed.id.toLowerCase()];
    delete this.userPasswords[removed.email.toLowerCase()];
    delete this.userPasswords[removed.name.toLowerCase()];
    this.savePersistentUsers();
    this.savePersistentPasswords();

    this.auditLogs.unshift({
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: adminUser.name,
      actorRole: adminUser.role,
      action: `ADMIN_DELETED_USER_${targetUserId}`,
      entityType: 'UserAccount',
      entityId: targetUserId,
      evidenceId: 'EV-10234',
      hashSha256: `sha256:usr_del_${Date.now()}`,
      status: 'VERIFIED',
      metadata: { deletedEmail: removed.email },
    });

    return true;
  }

  adminChangeUserPassword(adminUser: User, targetUserId: string, newPassword: string): boolean {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator has permission to reset/change analyst credentials.');
    }

    this.users = loadStoredUsers();
    this.userPasswords = loadStoredPasswords();

    const targetNorm = targetUserId.trim().toLowerCase();
    const user = this.users.find(
      (u) =>
        u.id.toLowerCase() === targetNorm ||
        u.email.toLowerCase() === targetNorm ||
        u.name.toLowerCase() === targetNorm
    );
    if (!user) {
      throw new Error(`Target user account "${targetUserId}" not found.`);
    }

    this.userPasswords[user.id.toLowerCase()] = newPassword;
    this.userPasswords[user.email.toLowerCase()] = newPassword;
    this.userPasswords[user.name.toLowerCase()] = newPassword;
    this.userPasswords[targetNorm] = newPassword;
    this.savePersistentPasswords();

    // Clear failed login attempts / lockouts for this user
    clearFailedLoginAttempts(user.id);
    clearFailedLoginAttempts(user.email);
    clearFailedLoginAttempts(user.name);
    clearFailedLoginAttempts(targetUserId);

    this.auditLogs.unshift({
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: adminUser.name,
      actorRole: adminUser.role,
      action: `ADMIN_PASSWORD_RESET_USER_${user.id}`,
      entityType: 'UserAccount',
      entityId: user.id,
      evidenceId: 'EV-10234',
      hashSha256: `sha256:pwd_rst_${Date.now()}`,
      status: 'VERIFIED',
    });

    return true;
  }

  adminUpdateUserPermissions(adminUser: User, targetUserId: string, permissions: any[]): User | null {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator can modify RBAC capability matrices.');
    }

    this.users = loadStoredUsers();

    const targetNorm = targetUserId.trim().toLowerCase();
    const user = this.users.find(
      (u) =>
        u.id.toLowerCase() === targetNorm ||
        u.email.toLowerCase() === targetNorm ||
        u.name.toLowerCase() === targetNorm
    );
    if (!user) return null;

    user.permissions = [...permissions];
    this.savePersistentUsers();

    this.auditLogs.unshift({
      id: `AUD-${(this.auditLogs.length + 1).toString().padStart(3, '0')}`,
      timestamp: new Date().toISOString(),
      actor: adminUser.name,
      actorRole: adminUser.role,
      action: `ADMIN_UPDATED_RBAC_PERMISSIONS_${user.id}`,
      entityType: 'UserAccount',
      entityId: user.id,
      evidenceId: 'EV-10234',
      hashSha256: `sha256:rbac_upd_${Date.now()}`,
      status: 'VERIFIED',
      metadata: { newPermissionsCount: permissions.length },
    });

    return user;
  }

  adminSyncMatrixWithUsers(adminUser: User, matrix: RBACMatrixRow[]): void {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator can sync matrix.');
    }

    this.users = loadStoredUsers();

    const roleToPerms: Record<string, Permission[]> = {
      L1_ANALYST: matrix.filter((m) => m.l1).map((m) => m.key),
      L2_ANALYST: matrix.filter((m) => m.l2).map((m) => m.key),
      L3_ANALYST: matrix.filter((m) => m.l3).map((m) => m.key),
      AUDITOR: matrix.filter((m) => m.auditor).map((m) => m.key),
      EMPLOYEE: matrix.filter((m) => m.employee).map((m) => m.key),
      SUPER_ADMIN: matrix.filter((m) => m.admin).map((m) => m.key),
    };

    for (const u of this.users) {
      if (roleToPerms[u.role]) {
        u.permissions = [...roleToPerms[u.role]];
      }
    }

    this.savePersistentUsers();
    savePersistentRBACMatrix(matrix);
  }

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
