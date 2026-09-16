import React, { useState } from 'react';
import { useAuthStore } from '../../store/authStore';
import {
  mockStateStore,
  loadStoredUsers,
  loadStoredRBACMatrix,
  savePersistentRBACMatrix,
  DEFAULT_RBAC_MATRIX,
  RBACMatrixRow,
} from '../../services/mock/mockStore';
import { User, UserRole, Permission } from '../../types';
import { Button } from '../../components/ui/Button';
import { StatusBadge } from '../../components/security/StatusBadge';
import { validateUserId, validatePassword } from '../../utils/security';
import {
  Users,
  Shield,
  Check,
  X,
  Plus,
  KeyRound,
  Trash2,
  Lock,
  AlertTriangle,
  ShieldCheck,
  UserPlus,
  CheckCircle2,
  RefreshCw,
  Sliders,
  Edit3,
} from 'lucide-react';
import { cn } from '../../utils/cn';

const PERMISSION_METADATA: Record<Permission, { label: string; desc: string; category: string }> = {
  VIEW_ALERTS: { label: 'View Alerts & Live Telemetry', desc: 'Real-time SIEM event stream & alert observation', category: 'Telemetry & Alerts' },
  VIEW_LOGS: { label: 'Query Historical Logs Explorer', desc: 'Deep search in indexed raw telemetry and audit events', category: 'Telemetry & Alerts' },
  BASIC_AI_QUERY: { label: 'Execute AI Search & Copilot', desc: 'Prompt AI investigator for MITRE correlation & summaries', category: 'AI & Investigation' },
  INVESTIGATE_INCIDENTS: { label: 'Perform Deep Incident Triage', desc: 'Inspect attack vectors, change incident severity & status', category: 'Incident Response' },
  ASSIGN_INCIDENTS: { label: 'Assign & Dispatch Incidents', desc: 'Delegate security tickets to specific tier analysts', category: 'Incident Response' },
  THREAT_HUNTING: { label: 'Advanced Threat Hunting & IOC Ingestion', desc: 'Create hunting queries, add custom threat indicators', category: 'Threat Intelligence' },
  SOAR_EXECUTE_ACTION: { label: 'Execute SOAR Playbooks & Actions', desc: 'Trigger automated containment, IP bans, host isolation', category: 'SOAR Automation' },
  SOAR_APPROVE_ACTION: { label: 'Dual-Custody SOAR Response Sign-off', desc: 'Authorize high-impact remediation requiring secondary review', category: 'SOAR Automation' },
  VIEW_AUDIT: { label: 'Inspect SHA-256 Ledger & Logs', desc: 'Query cryptographic audit log of all system changes', category: 'Compliance & Audit' },
  VIEW_PROVENANCE: { label: 'Verify Evidence & Blast Radius Graphs', desc: 'Explore forensic provenance and entity connection graphs', category: 'Compliance & Audit' },
  GENERATE_REPORTS: { label: 'Export Executive & Compliance Briefs', desc: 'Produce PDF/CSV compliance dossiers and posture reports', category: 'Reporting' },
  MANAGE_USERS: { label: 'Provision Users & Reset Credentials', desc: 'Add new analysts, modify identities, rotate passwords', category: 'Administration' },
  MANAGE_POLICIES: { label: 'Create & Modify Zero-Trust Policies', desc: 'Define firewall, behavioral rules, and rate limits', category: 'Administration' },
  MANAGE_SETTINGS: { label: 'Configure Global Platform Parameters', desc: 'Adjust enterprise SOC operational knobs and thresholds', category: 'Administration' },
  MANAGE_CONNECTORS: { label: 'Ingest SIEM / EDR Stream Connectors', desc: 'Register API connectors, syslog collectors, and agents', category: 'Administration' },
};

export const UsersPage: React.FC = () => {
  const {
    user: currentUser,
    adminCreateUser,
    adminUpdateUser,
    adminDeleteUser,
    adminChangePassword,
    adminUpdatePermissions,
  } = useAuthStore();
  const isAdmin = currentUser?.role === 'SUPER_ADMIN';

  const [activeTab, setActiveTab] = useState<'users' | 'matrix'>('users');
  const [usersList, setUsersList] = useState<User[]>(() => loadStoredUsers());
  
  // Feedback Messages
  const [notification, setNotification] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Modal States
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [passwordModalOpen, setPasswordModalOpen] = useState(false);
  const [selectedUserForPassword, setSelectedUserForPassword] = useState<User | null>(null);
  
  // Edit User State
  const [editModalOpen, setEditModalOpen] = useState(false);
  const [selectedUserForEdit, setSelectedUserForEdit] = useState<User | null>(null);
  const [editUserName, setEditUserName] = useState('');
  const [editUserEmail, setEditUserEmail] = useState('');
  const [editUserRole, setEditUserRole] = useState<UserRole>('L1_ANALYST');
  const [editUserDept, setEditUserDept] = useState('');
  const [editUserStatus, setEditUserStatus] = useState<'ACTIVE' | 'SUSPENDED' | 'LOCKED'>('ACTIVE');
  const [editError, setEditError] = useState<string | null>(null);

  // User RBAC Rights / Permissions Modal State
  const [permissionsModalOpen, setPermissionsModalOpen] = useState(false);
  const [selectedUserForPermissions, setSelectedUserForPermissions] = useState<User | null>(null);
  const [userSelectedPermissions, setUserSelectedPermissions] = useState<Permission[]>([]);
  const [permsSaving, setPermsSaving] = useState(false);

  // New User Form State
  const [newUserName, setNewUserName] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserRole, setNewUserRole] = useState<UserRole>('L1_ANALYST');
  const [newUserDept, setNewUserDept] = useState('SOC Operations Tier-1');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [createErrors, setCreateErrors] = useState<{ email?: string; password?: string }>({});

  // Password Reset Form State
  const [newResetPassword, setNewResetPassword] = useState('');
  const [resetError, setResetError] = useState<string | null>(null);

  // RBAC Matrix State with persistent storage
  const [permissionsMatrix, setPermissionsMatrix] = useState<RBACMatrixRow[]>(() => loadStoredRBACMatrix());

  const showNotification = (type: 'success' | 'error', message: string) => {
    setNotification({ type, message });
    setTimeout(() => setNotification(null), 5000);
  };

  // Sync users and matrix from persistent storage on mount and tab change
  React.useEffect(() => {
    const persistedUsers = loadStoredUsers();
    mockStateStore.users = persistedUsers;
    setUsersList(persistedUsers);
    setPermissionsMatrix(loadStoredRBACMatrix());
  }, [activeTab]);

  // Open Edit User Modal
  const handleOpenEditModal = (u: User) => {
    setSelectedUserForEdit(u);
    setEditUserName(u.name);
    setEditUserEmail(u.email);
    setEditUserDept(u.department);
    setEditUserRole(u.role);
    setEditUserStatus(u.status);
    setEditError(null);
    setEditModalOpen(true);
  };

  // Admin Handle Edit User Submit (Rename or change details)
  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !selectedUserForEdit) return;

    if (!editUserName.trim()) {
      setEditError('Analyst name cannot be empty.');
      return;
    }

    const emailVal = validateUserId(editUserEmail);
    if (!emailVal.valid) {
      setEditError(emailVal.error || 'Invalid email format.');
      return;
    }

    try {
      const updated = await adminUpdateUser(selectedUserForEdit.id, {
        name: editUserName.trim(),
        email: editUserEmail.trim(),
        department: editUserDept.trim(),
        role: editUserRole,
        status: editUserStatus,
      });

      setUsersList(loadStoredUsers());
      setEditModalOpen(false);
      showNotification('success', `Analyst identity updated: "${updated.name}" (${updated.id}). Changes persisted.`);
    } catch (err) {
      setEditError(err instanceof Error ? err.message : 'User update failed.');
    }
  };

  // Admin Handle Create User
  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin) return;

    const emailVal = validateUserId(newUserEmail);
    const passVal = validatePassword(newUserPassword);

    const errors: { email?: string; password?: string } = {};
    if (!emailVal.valid) errors.email = emailVal.error;
    if (!passVal.valid) errors.password = passVal.error;

    if (Object.keys(errors).length > 0) {
      setCreateErrors(errors);
      return;
    }

    try {
      const created = await adminCreateUser(
        {
          name: newUserName,
          email: newUserEmail,
          role: newUserRole,
          department: newUserDept,
        },
        newUserPassword
      );

      setUsersList(loadStoredUsers());
      setCreateModalOpen(false);
      setNewUserName('');
      setNewUserEmail('');
      setNewUserPassword('');
      setCreateErrors({});
      showNotification('success', `Analyst "${created.name}" (${created.id}) successfully provisioned.`);
    } catch (err) {
      showNotification('error', err instanceof Error ? err.message : 'User creation failed.');
    }
  };

  // Admin Handle Delete User
  const handleDeleteUser = async (u: User) => {
    if (!isAdmin) return;
    if (u.id === 'CSDS-ADMIN1011' || u.role === 'SUPER_ADMIN') {
      showNotification('error', 'Security Policy: Primary Root Administrator cannot be removed.');
      return;
    }

    if (window.confirm(`Confirm account removal for "${u.name}" (${u.email})? This action is logged to immutable audit ledger.`)) {
      try {
        await adminDeleteUser(u.id);
        setUsersList(loadStoredUsers());
        showNotification('success', `User account ${u.id} (${u.email}) deactivated and removed.`);
      } catch (err) {
        showNotification('error', err instanceof Error ? err.message : 'User deletion failed.');
      }
    }
  };

  // Admin Handle Change Password
  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !selectedUserForPassword) return;

    const passVal = validatePassword(newResetPassword);
    if (!passVal.valid) {
      setResetError(passVal.error || 'Invalid password.');
      return;
    }

    try {
      await adminChangePassword(selectedUserForPassword.id, newResetPassword);
      setPasswordModalOpen(false);
      setNewResetPassword('');
      setResetError(null);
      showNotification(
        'success',
        `Password updated for ${selectedUserForPassword.name} (${selectedUserForPassword.id}). Stored in persistent identity vault.`
      );
    } catch (err) {
      setResetError(err instanceof Error ? err.message : 'Password update failed.');
    }
  };

  // Admin Toggle RBAC Permission Matrix Cell
  const togglePermissionRule = (permKey: Permission, roleKey: 'l1' | 'l2' | 'l3' | 'auditor' | 'employee') => {
    if (!isAdmin) {
      showNotification('error', 'Unauthorized: Only Super Administrator can write RBAC rules.');
      return;
    }

    setPermissionsMatrix((prev) => {
      const updated = prev.map((item) => {
        if (item.key === permKey) {
          return { ...item, [roleKey]: !item[roleKey] };
        }
        return item;
      });
      savePersistentRBACMatrix(updated);
      return updated;
    });
    showNotification('success', `RBAC rule updated and saved for capability: ${permKey}.`);
  };

  // Admin Sync Matrix Rules to All Current Analysts by Role
  const handleSyncMatrixWithUsers = () => {
    if (!isAdmin || !currentUser) return;
    try {
      mockStateStore.adminSyncMatrixWithUsers(currentUser, permissionsMatrix);
      setUsersList(loadStoredUsers());
      showNotification('success', 'Global RBAC capability matrix applied to all analysts in directory.');
    } catch (err) {
      showNotification('error', err instanceof Error ? err.message : 'Failed to apply matrix.');
    }
  };

  // Admin Reset Matrix Rules to Defaults
  const handleResetMatrix = () => {
    if (!isAdmin) return;
    savePersistentRBACMatrix(DEFAULT_RBAC_MATRIX);
    setPermissionsMatrix(DEFAULT_RBAC_MATRIX);
    showNotification('success', 'RBAC capability matrix reset to NIST standard defaults.');
  };

  // Admin Handle Open User RBAC Rights Modal
  const handleOpenPermissionsModal = (u: User) => {
    setSelectedUserForPermissions(u);
    setUserSelectedPermissions([...u.permissions]);
    setPermissionsModalOpen(true);
  };

  // Admin Toggle Specific Capability for Analyst
  const handleToggleUserPermission = (perm: Permission) => {
    setUserSelectedPermissions((prev) =>
      prev.includes(perm) ? prev.filter((p) => p !== perm) : [...prev, perm]
    );
  };

  // Admin Grant All Rights to Analyst
  const handleGrantAllPermissions = () => {
    const all = Object.keys(PERMISSION_METADATA) as Permission[];
    setUserSelectedPermissions(all);
  };

  // Admin Reset Analyst Rights to Role Defaults
  const handleResetToRolePermissions = () => {
    if (!selectedUserForPermissions) return;
    const role = selectedUserForPermissions.role;
    const roleKey =
      role === 'L3_ANALYST'
        ? 'l3'
        : role === 'L2_ANALYST'
        ? 'l2'
        : role === 'L1_ANALYST'
        ? 'l1'
        : role === 'AUDITOR'
        ? 'auditor'
        : role === 'EMPLOYEE'
        ? 'employee'
        : 'admin';
    const defaults = permissionsMatrix
      .filter((row) => (roleKey === 'admin' ? row.admin : (row as any)[roleKey]))
      .map((row) => row.key);
    setUserSelectedPermissions(defaults);
  };

  // Admin Clear All Rights
  const handleClearAllPermissions = () => {
    setUserSelectedPermissions([]);
  };

  // Admin Save Custom Assigned Rights
  const handleSaveUserPermissions = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !selectedUserForPermissions) return;
    try {
      setPermsSaving(true);
      await adminUpdatePermissions(selectedUserForPermissions.id, userSelectedPermissions);
      setUsersList(loadStoredUsers());
      setPermissionsModalOpen(false);
      showNotification(
        'success',
        `RBAC capability rights successfully granted to "${selectedUserForPermissions.name}" (${userSelectedPermissions.length} active capabilities).`
      );
    } catch (err) {
      showNotification('error', err instanceof Error ? err.message : 'Failed to update user permissions.');
    } finally {
      setPermsSaving(false);
    }
  };

  return (
    <div className="space-y-4 select-none">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-xl shadow-lg">
        <div className="flex items-center gap-3">
          <div className="p-2.5 bg-gradient-to-br from-cyan-600 to-indigo-600 rounded-lg text-white shadow-md">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                USER GOVERNANCE & ACCESS CONTROL (RBAC)
              </h1>
              <span className="px-2 py-0.5 bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 rounded font-mono text-[10px] font-bold">
                OWASP 2025 ENFORCED
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5 font-mono">
              Centralized identity governance, analyst provisioning, credential rotation, and capability rule matrix.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-xs">
          <Button
            variant={activeTab === 'users' ? 'primary' : 'secondary'}
            size="xs"
            onClick={() => setActiveTab('users')}
          >
            Analyst Directory ({usersList.length})
          </Button>
          <Button
            variant={activeTab === 'matrix' ? 'primary' : 'secondary'}
            size="xs"
            onClick={() => setActiveTab('matrix')}
          >
            RBAC Matrix Editor
          </Button>
          {isAdmin && (
            <Button
              variant="primary"
              size="xs"
              onClick={() => setCreateModalOpen(true)}
              leftIcon={<UserPlus className="w-3.5 h-3.5" />}
              className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
            >
              Provision Analyst
            </Button>
          )}
        </div>
      </div>

      {/* Security Toast Notification */}
      {notification && (
        <div
          className={`p-3 rounded-lg border text-xs font-mono flex items-center justify-between animate-in fade-in slide-in-from-top-2 duration-200 ${
            notification.type === 'success'
              ? 'bg-emerald-950/50 border-emerald-800 text-emerald-300'
              : 'bg-red-950/50 border-red-800 text-red-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {notification.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0" />
            )}
            <span>{notification.message}</span>
          </div>
          <button
            onClick={() => setNotification(null)}
            className="text-slate-400 hover:text-slate-200 text-xs px-1"
          >
            ✕
          </button>
        </div>
      )}

      {/* Admin Governance Banner */}
      <div className="p-3 bg-[#080d17] border border-[#182235] rounded-lg text-xs font-mono flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-slate-300">
          <Shield className="w-4 h-4 text-cyan-400" />
          <span>
            Active Admin Identity: <strong className="text-cyan-300">{currentUser?.id || 'Enterprise Administrator'} ({currentUser?.role || 'SUPER_ADMIN'})</strong>
          </span>
        </div>
        <span className="text-[10px] text-slate-400 font-sans">
          Prohibited in Passwords: <code className="text-amber-400 font-mono font-bold">- ? -- # &lt; &gt;</code> | In User IDs: <code className="text-amber-400 font-mono font-bold">? -- # &lt; &gt;</code>
        </span>
      </div>

      {/* Tab: User Directory */}
      {activeTab === 'users' && (
        <div className="bg-[#0c121e] border border-[#1f2d47] rounded-xl overflow-x-auto shadow-inner">
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-3 px-3.5">Security ID</th>
                <th className="py-3 px-3.5">Analyst Name</th>
                <th className="py-3 px-3.5">Security Email</th>
                <th className="py-3 px-3.5">Assigned Role</th>
                <th className="py-3 px-3.5">Department</th>
                <th className="py-3 px-3.5">Status</th>
                <th className="py-3 px-3.5 text-right">Admin Governance Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {usersList.map((u) => {
                const isRootAdmin = u.id === 'CSDS-ADMIN1011';
                return (
                  <tr key={u.id} className="soc-table-row hover:bg-[#121c2e]/60 transition-colors">
                    <td className="py-3 px-3.5 font-bold text-cyan-300 whitespace-nowrap">
                      {u.id}
                    </td>
                    <td className="py-3 px-3.5 font-semibold text-slate-100 whitespace-nowrap">
                      {u.name}
                    </td>
                    <td className="py-3 px-3.5 text-slate-300 whitespace-nowrap">{u.email}</td>
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <span
                        className={cn(
                          'text-[10px] px-2 py-0.5 border rounded font-semibold',
                          isRootAdmin
                            ? 'bg-amber-950/60 border-amber-800 text-amber-300'
                            : 'bg-[#121b2f] border-[#1e2d47] text-slate-300'
                        )}
                      >
                        {u.role.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="py-3 px-3.5 text-slate-400 whitespace-nowrap font-sans">{u.department}</td>
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <StatusBadge status={u.status} size="xs" />
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap text-right">
                      {isAdmin ? (
                        <div className="flex items-center justify-end gap-1.5">
                          {/* Edit Name & Profile Button */}
                          <button
                            onClick={() => handleOpenEditModal(u)}
                            title="Edit Analyst Identity & Change Name"
                            className="flex items-center gap-1 px-2 py-1 bg-[#16223b] hover:bg-emerald-950 border border-[#233554] hover:border-emerald-600 text-emerald-300 rounded text-[10px] transition-colors"
                          >
                            <Edit3 className="w-3 h-3" />
                            <span>Edit Name</span>
                          </button>

                          {/* Change Password Button */}
                          <button
                            onClick={() => {
                              setSelectedUserForPassword(u);
                              setNewResetPassword('');
                              setResetError(null);
                              setPasswordModalOpen(true);
                            }}
                            title="Admin Change Password"
                            className="flex items-center gap-1 px-2 py-1 bg-[#16223b] hover:bg-cyan-950 border border-[#233554] hover:border-cyan-600 text-cyan-300 rounded text-[10px] transition-colors"
                          >
                            <KeyRound className="w-3 h-3" />
                            <span>Change Pwd</span>
                          </button>

                          {/* Pass / Assign RBAC Rights Button */}
                          <button
                            onClick={() => handleOpenPermissionsModal(u)}
                            title="Admin Pass & Configure RBAC Rights for this User"
                            className="flex items-center gap-1 px-2 py-1 bg-[#16223b] hover:bg-indigo-950 border border-[#233554] hover:border-indigo-500 text-indigo-300 rounded text-[10px] transition-colors"
                          >
                            <ShieldCheck className="w-3 h-3" />
                            <span>RBAC Rights ({u.permissions.length})</span>
                          </button>

                          {/* Delete User Button (disabled for root admin) */}
                          {!isRootAdmin && (
                            <button
                              onClick={() => handleDeleteUser(u)}
                              title="Deactivate / Remove User"
                              className="flex items-center gap-1 px-2 py-1 bg-red-950/40 hover:bg-red-950 border border-red-800/60 hover:border-red-600 text-red-300 rounded text-[10px] transition-colors"
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>Remove</span>
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="text-[10px] text-slate-600 font-mono">Restricted to Admin</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Tab: RBAC Permission Matrix Rule Editor */}
      {activeTab === 'matrix' && (
        <div className="bg-[#0c121e] border border-[#1f2d47] rounded-xl overflow-x-auto shadow-inner">
          <div className="p-3 bg-[#090e18] border-b border-[#182235] flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-300">
            <span className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              Interactive Rule Writer: Click capability switches to reconfigure role boundaries.
            </span>
            {isAdmin && (
              <div className="flex items-center gap-2">
                <button
                  onClick={handleSyncMatrixWithUsers}
                  title="Push updated matrix rules to all analysts according to their assigned roles"
                  className="flex items-center gap-1 px-2.5 py-1 bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-800 text-cyan-300 rounded text-[11px] font-bold transition-colors"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Apply Matrix to Analysts</span>
                </button>
                <button
                  onClick={handleResetMatrix}
                  title="Reset matrix to standard NIST defaults"
                  className="flex items-center gap-1 px-2.5 py-1 bg-[#16223b] hover:bg-slate-800 border border-[#233554] text-slate-300 rounded text-[11px] transition-colors"
                >
                  <span>Reset Matrix</span>
                </button>
              </div>
            )}
          </div>
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Security Capability</th>
                <th className="py-2.5 px-3 text-center">Super Admin</th>
                <th className="py-2.5 px-3 text-center">L3 Analyst</th>
                <th className="py-2.5 px-3 text-center">L2 Analyst</th>
                <th className="py-2.5 px-3 text-center">L1 Analyst</th>
                <th className="py-2.5 px-3 text-center">Auditor</th>
                <th className="py-2.5 px-3 text-center">Employee</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#182235]/60">
              {permissionsMatrix.map((perm) => (
                <tr key={perm.key} className="soc-table-row hover:bg-[#121c2e]/60 transition-colors">
                  <td className="py-2.5 px-3 text-slate-200 font-sans font-semibold">
                    {perm.label}
                  </td>
                  {/* Super Admin Always Allowed */}
                  <td className="py-2.5 px-3 text-center">
                    <Check className="w-4 h-4 text-emerald-400 mx-auto" />
                  </td>
                  {/* L3 Analyst Switch */}
                  <td className="py-2.5 px-3 text-center">
                    <button
                      onClick={() => togglePermissionRule(perm.key, 'l3')}
                      className={`p-1 rounded transition-colors ${
                        perm.l3 ? 'text-emerald-400 hover:bg-emerald-950/40' : 'text-slate-600 hover:bg-slate-800'
                      }`}
                    >
                      {perm.l3 ? <Check className="w-4 h-4 mx-auto" /> : <X className="w-4 h-4 mx-auto" />}
                    </button>
                  </td>
                  {/* L2 Analyst Switch */}
                  <td className="py-2.5 px-3 text-center">
                    <button
                      onClick={() => togglePermissionRule(perm.key, 'l2')}
                      className={`p-1 rounded transition-colors ${
                        perm.l2 ? 'text-emerald-400 hover:bg-emerald-950/40' : 'text-slate-600 hover:bg-slate-800'
                      }`}
                    >
                      {perm.l2 ? <Check className="w-4 h-4 mx-auto" /> : <X className="w-4 h-4 mx-auto" />}
                    </button>
                  </td>
                  {/* L1 Analyst Switch */}
                  <td className="py-2.5 px-3 text-center">
                    <button
                      onClick={() => togglePermissionRule(perm.key, 'l1')}
                      className={`p-1 rounded transition-colors ${
                        perm.l1 ? 'text-emerald-400 hover:bg-emerald-950/40' : 'text-slate-600 hover:bg-slate-800'
                      }`}
                    >
                      {perm.l1 ? <Check className="w-4 h-4 mx-auto" /> : <X className="w-4 h-4 mx-auto" />}
                    </button>
                  </td>
                  {/* Auditor Switch */}
                  <td className="py-2.5 px-3 text-center">
                    <button
                      onClick={() => togglePermissionRule(perm.key, 'auditor')}
                      className={`p-1 rounded transition-colors ${
                        perm.auditor ? 'text-emerald-400 hover:bg-emerald-950/40' : 'text-slate-600 hover:bg-slate-800'
                      }`}
                    >
                      {perm.auditor ? <Check className="w-4 h-4 mx-auto" /> : <X className="w-4 h-4 mx-auto" />}
                    </button>
                  </td>
                  {/* Employee Switch */}
                  <td className="py-2.5 px-3 text-center">
                    <button
                      onClick={() => togglePermissionRule(perm.key, 'employee')}
                      className={`p-1 rounded transition-colors ${
                        perm.employee ? 'text-emerald-400 hover:bg-emerald-950/40' : 'text-slate-600 hover:bg-slate-800'
                      }`}
                    >
                      {perm.employee ? <Check className="w-4 h-4 mx-auto" /> : <X className="w-4 h-4 mx-auto" />}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* ==================================================================== */}
      {/* MODAL 1: ADMIN PROVISION NEW USER                                    */}
      {/* ==================================================================== */}
      {createModalOpen && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-in fade-in duration-150">
          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden">
            <div className="p-5 border-b border-[#182235] bg-[#090e18] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="p-2 bg-emerald-950/80 border border-emerald-800/80 rounded-lg text-emerald-400">
                  <UserPlus className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold font-mono text-slate-100 uppercase">
                    PROVISION NEW SOC ANALYST
                  </h3>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Admin credential creation gated with OWASP 2025 character filters
                  </p>
                </div>
              </div>
              <button
                onClick={() => setCreateModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 text-lg px-2"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleCreateSubmit} className="p-5 space-y-4 font-mono text-xs">
              {/* Full Name */}
              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  Analyst Full Name
                </label>
                <input
                  type="text"
                  required
                  value={newUserName}
                  onChange={(e) => setNewUserName(e.target.value)}
                  placeholder="e.g. Jordan Vance"
                  className="w-full bg-[#080d17] border border-[#1e2d47] focus:border-cyan-500 text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none"
                />
              </div>

              {/* Email / Security ID */}
              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  Security Email / User ID
                </label>
                <input
                  type="text"
                  required
                  value={newUserEmail}
                  onChange={(e) => {
                    setNewUserEmail(e.target.value);
                    const v = validateUserId(e.target.value);
                    setCreateErrors((prev) => ({ ...prev, email: v.valid ? undefined : v.error }));
                  }}
                  placeholder="e.g. analyst@cybershark.defense or USR-1001"
                  className={`w-full bg-[#080d17] border ${
                    createErrors.email ? 'border-red-500' : 'border-[#1e2d47] focus:border-cyan-500'
                  } text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none`}
                />
                {createErrors.email && (
                  <p className="text-red-400 text-[10px] mt-1 flex items-center gap-1">
                    <AlertTriangle className="w-3 h-3 flex-shrink-0" />
                    {createErrors.email}
                  </p>
                )}
              </div>

              {/* Role & Department */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                    Assigned Role
                  </label>
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as UserRole)}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="L1_ANALYST">L1 Analyst</option>
                    <option value="L2_ANALYST">L2 Analyst</option>
                    <option value="L3_ANALYST">L3 Analyst</option>
                    <option value="AUDITOR">Auditor</option>
                    <option value="EMPLOYEE">Employee</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                    Department
                  </label>
                  <input
                    type="text"
                    required
                    value={newUserDept}
                    onChange={(e) => setNewUserDept(e.target.value)}
                    placeholder="e.g. Incident Response"
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              {/* Initial Password */}
              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  Initial Password
                </label>
                <input
                  type="password"
                  required
                  value={newUserPassword}
                  onChange={(e) => {
                    setNewUserPassword(e.target.value);
                    const v = validatePassword(e.target.value);
                    setCreateErrors((prev) => ({ ...prev, password: v.valid ? undefined : v.error }));
                  }}
                  placeholder="Min 8 characters"
                  className={`w-full bg-[#080d17] border ${
                    createErrors.password ? 'border-red-500' : 'border-[#1e2d47] focus:border-cyan-500'
                  } text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none`}
                />
                {createErrors.password && (
                  <p className="text-red-400 text-[10px] mt-1 flex items-center gap-1">
                    <AlertTriangle className="w-3 h-3 flex-shrink-0" />
                    {createErrors.password}
                  </p>
                )}
              </div>

              <div className="pt-2 flex items-center justify-end gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setCreateModalOpen(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  disabled={!!createErrors.email || !!createErrors.password || !newUserName || !newUserEmail || !newUserPassword}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
                >
                  Confirm Provisioning
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================================================================== */}
      {/* MODAL 2: ADMIN EDIT USER IDENTITY & CHANGE NAME                      */}
      {/* ==================================================================== */}
      {editModalOpen && selectedUserForEdit && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-in fade-in duration-150">
          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden">
            <div className="p-5 border-b border-[#182235] bg-[#090e18] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="p-2 bg-emerald-950/80 border border-emerald-800/80 rounded-lg text-emerald-400">
                  <Edit3 className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold font-mono text-slate-100 uppercase">
                    EDIT USER IDENTITY & RENAME
                  </h3>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Admin Governance Override for Account: {selectedUserForEdit.id}
                  </p>
                </div>
              </div>
              <button
                onClick={() => setEditModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 text-lg px-2"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleEditSubmit} className="p-5 space-y-4 font-mono text-xs">
              {editError && (
                <div className="p-3 bg-red-950/50 border border-red-800 text-red-300 rounded text-xs flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                  <span>{editError}</span>
                </div>
              )}

              {/* Name Field */}
              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  Employee / Analyst Full Name
                </label>
                <input
                  type="text"
                  required
                  value={editUserName}
                  onChange={(e) => setEditUserName(e.target.value)}
                  placeholder="e.g. Sarah Miller (or change new employee to old one)"
                  className="w-full bg-[#080d17] border border-[#1e2d47] focus:border-cyan-500 text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none"
                />
              </div>

              {/* Email Field */}
              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  Security Email
                </label>
                <input
                  type="text"
                  required
                  value={editUserEmail}
                  onChange={(e) => setEditUserEmail(e.target.value)}
                  placeholder="analyst@cybershark.defense"
                  className="w-full bg-[#080d17] border border-[#1e2d47] focus:border-cyan-500 text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none"
                />
              </div>

              {/* Department & Role */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                    Department
                  </label>
                  <input
                    type="text"
                    required
                    value={editUserDept}
                    onChange={(e) => setEditUserDept(e.target.value)}
                    className="w-full bg-[#080d17] border border-[#1e2d47] focus:border-cyan-500 text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                    Assigned Role
                  </label>
                  <select
                    value={editUserRole}
                    disabled={selectedUserForEdit.id === 'CSDS-ADMIN1011'}
                    onChange={(e) => setEditUserRole(e.target.value as UserRole)}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
                  >
                    <option value="SUPER_ADMIN">Super Admin</option>
                    <option value="L3_ANALYST">L3 Analyst</option>
                    <option value="L2_ANALYST">L2 Analyst</option>
                    <option value="L1_ANALYST">L1 Analyst</option>
                    <option value="AUDITOR">Auditor</option>
                    <option value="EMPLOYEE">Employee</option>
                  </select>
                </div>
              </div>

              {/* Status */}
              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  Account Status
                </label>
                <select
                  value={editUserStatus}
                  disabled={selectedUserForEdit.id === 'CSDS-ADMIN1011'}
                  onChange={(e) => setEditUserStatus(e.target.value as 'ACTIVE' | 'SUSPENDED' | 'LOCKED')}
                  className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
                >
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="SUSPENDED">SUSPENDED</option>
                  <option value="LOCKED">LOCKED</option>
                </select>
              </div>

              <div className="pt-2 flex items-center justify-end gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setEditModalOpen(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
                >
                  Save Changes
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================================================================== */}
      {/* MODAL 3: ADMIN CHANGE USER PASSWORD                                  */}
      {/* ==================================================================== */}
      {passwordModalOpen && selectedUserForPassword && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-in fade-in duration-150">
          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-2xl w-full max-w-md shadow-2xl overflow-hidden">
            <div className="p-5 border-b border-[#182235] bg-[#090e18] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="p-2 bg-cyan-950/80 border border-cyan-800/80 rounded-lg text-cyan-400">
                  <KeyRound className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold font-mono text-slate-100 uppercase">
                    CHANGE USER PASSWORD
                  </h3>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Admin Credential Override for {selectedUserForPassword.name}
                  </p>
                </div>
              </div>
              <button
                onClick={() => setPasswordModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 text-lg px-2"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handlePasswordSubmit} className="p-5 space-y-4 font-mono text-xs">
              <div className="p-3 bg-[#080d17] border border-[#182235] rounded-lg space-y-1">
                <p className="text-slate-400 text-[10px]">Target Account:</p>
                <p className="text-slate-200 font-bold">{selectedUserForPassword.name} ({selectedUserForPassword.id})</p>
                <p className="text-cyan-400 text-[11px]">{selectedUserForPassword.email}</p>
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1 uppercase tracking-wider text-[11px]">
                  New Password
                </label>
                <input
                  type="password"
                  required
                  value={newResetPassword}
                  onChange={(e) => {
                    setNewResetPassword(e.target.value);
                    const v = validatePassword(e.target.value);
                    setResetError(v.valid ? null : v.error || 'Invalid password.');
                  }}
                  placeholder="Min 8 characters"
                  className={`w-full bg-[#080d17] border ${
                    resetError ? 'border-red-500' : 'border-[#1e2d47] focus:border-cyan-500'
                  } text-slate-100 text-xs rounded-lg px-3 py-2 focus:outline-none`}
                />
                {resetError && (
                  <p className="text-red-400 text-[10px] mt-1 flex items-center gap-1">
                    <AlertTriangle className="w-3 h-3 flex-shrink-0" />
                    {resetError}
                  </p>
                )}
              </div>

              <div className="pt-2 flex items-center justify-end gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setPasswordModalOpen(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  disabled={!!resetError || !newResetPassword}
                  className="bg-cyan-600 hover:bg-cyan-500 text-white font-bold"
                >
                  Update User Password
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================================================================== */}
      {/* MODAL 4: ADMIN PASS & ASSIGN USER RBAC CAPABILITIES / PERMISSIONS   */}
      {/* ==================================================================== */}
      {permissionsModalOpen && selectedUserForPermissions && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-in fade-in duration-150">
          <div className="bg-[#0c121e] border border-[#1f2d47] rounded-2xl w-full max-w-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
            <div className="p-4 border-b border-[#182235] bg-[#090e18] flex items-center justify-between flex-shrink-0">
              <div className="flex items-center gap-2.5">
                <div className="p-2 bg-indigo-950/80 border border-indigo-800/80 rounded-lg text-indigo-400">
                  <ShieldCheck className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold font-mono text-slate-100 uppercase">
                    GRANT & PASS RBAC CAPABILITIES
                  </h3>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Direct Authorization Rights Assignment for {selectedUserForPermissions.name} ({selectedUserForPermissions.id})
                  </p>
                </div>
              </div>
              <button
                onClick={() => setPermissionsModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 text-lg px-2"
              >
                ✕
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 overflow-y-auto space-y-4 font-mono text-xs flex-1">
              {/* User overview banner */}
              <div className="p-3 bg-[#080d17] border border-[#182235] rounded-lg flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="text-slate-400 text-[10px] block">Target Identity:</span>
                  <span className="text-slate-100 font-bold">{selectedUserForPermissions.name}</span>
                  <span className="text-cyan-400 text-[11px] ml-2 font-mono">[{selectedUserForPermissions.email}]</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 bg-[#121b2f] border border-[#1e2d47] text-slate-300 rounded text-[10px]">
                    Role: {selectedUserForPermissions.role}
                  </span>
                  <span className="px-2 py-0.5 bg-indigo-950/80 border border-indigo-800 text-indigo-300 rounded text-[10px] font-bold">
                    {userSelectedPermissions.length} Active Rights
                  </span>
                </div>
              </div>

              {/* Quick actions bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 bg-[#0a101d] p-2.5 rounded-lg border border-[#182235]">
                <span className="text-[11px] text-slate-400">Admin Presets:</span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleGrantAllPermissions}
                    className="px-2.5 py-1 bg-emerald-950/60 hover:bg-emerald-900 border border-emerald-800 text-emerald-300 rounded text-[10px] font-bold transition-colors"
                  >
                    Grant All Rights
                  </button>
                  <button
                    type="button"
                    onClick={handleResetToRolePermissions}
                    className="px-2.5 py-1 bg-cyan-950/60 hover:bg-cyan-900 border border-cyan-800 text-cyan-300 rounded text-[10px] font-bold transition-colors"
                  >
                    Apply Role Standard
                  </button>
                  <button
                    type="button"
                    onClick={handleClearAllPermissions}
                    className="px-2.5 py-1 bg-red-950/60 hover:bg-red-900 border border-red-800 text-red-300 rounded text-[10px] font-bold transition-colors"
                  >
                    Revoke All
                  </button>
                </div>
              </div>

              {/* Categorized Permissions Grid */}
              <div className="space-y-3">
                {Object.entries(
                  Object.entries(PERMISSION_METADATA).reduce<Record<string, { key: Permission; label: string; desc: string }[]>>(
                    (acc, [k, meta]) => {
                      const cat = meta.category;
                      if (!acc[cat]) acc[cat] = [];
                      acc[cat].push({ key: k as Permission, label: meta.label, desc: meta.desc });
                      return acc;
                    },
                    {}
                  )
                ).map(([category, perms]) => (
                  <div key={category} className="bg-[#080d17] border border-[#182235] rounded-lg p-3">
                    <div className="text-[11px] font-bold text-slate-400 uppercase tracking-wider mb-2 border-b border-[#182235] pb-1">
                      {category}
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {perms.map((p) => {
                        const isGranted = userSelectedPermissions.includes(p.key);
                        return (
                          <div
                            key={p.key}
                            onClick={() => handleToggleUserPermission(p.key)}
                            className={`flex items-start gap-2.5 p-2 rounded cursor-pointer border transition-all ${
                              isGranted
                                ? 'bg-indigo-950/40 border-indigo-700/60 text-indigo-200'
                                : 'bg-[#0a101d] border-[#182235] text-slate-400 hover:border-slate-600'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={isGranted}
                              onChange={() => {}} // handled by parent div click
                              className="mt-0.5 rounded bg-[#080d17] border-[#223555] text-indigo-500 focus:ring-0 cursor-pointer"
                            />
                            <div className="min-w-0">
                              <p className={`font-semibold text-[11px] ${isGranted ? 'text-indigo-200 font-sans' : 'text-slate-300 font-sans'}`}>
                                {p.label}
                              </p>
                              <p className="text-[10px] text-slate-400 font-mono line-clamp-1">{p.desc}</p>
                              <p className="text-[9px] text-slate-400 font-mono">{p.key}</p>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-[#182235] bg-[#090e18] flex items-center justify-between flex-shrink-0">
              <span className="text-[11px] text-slate-400">
                Granting <strong className="text-cyan-300">{userSelectedPermissions.length}</strong> permissions to {selectedUserForPermissions.name}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setPermissionsModalOpen(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  disabled={permsSaving}
                  onClick={handleSaveUserPermissions}
                  className="bg-indigo-600 hover:bg-indigo-500 text-white font-bold"
                >
                  {permsSaving ? 'Committing...' : 'Authorize & Pass Rights'}
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
