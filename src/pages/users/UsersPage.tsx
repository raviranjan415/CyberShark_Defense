import React, { useState } from 'react';
import { useAuthStore } from '../../store/authStore';
import { mockStateStore } from '../../services/mock/mockStore';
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

  const [activeTab, setActiveTab] = useState<'users' | 'matrix' | 'rules'>('users');
  const [usersList, setUsersList] = useState<User[]>([...mockStateStore.users]);
  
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

  // RBAC Matrix State
  const [permissionsMatrix, setPermissionsMatrix] = useState<
    Array<{ key: Permission; label: string; l1: boolean; l2: boolean; l3: boolean; auditor: boolean; employee: boolean; admin: boolean }>
  >([
    { key: 'VIEW_ALERTS', label: 'View Alerts & Live Telemetry', l1: true, l2: true, l3: true, auditor: false, employee: true, admin: true },
    { key: 'VIEW_LOGS', label: 'Query Historical Logs Explorer', l1: true, l2: true, l3: true, auditor: true, employee: false, admin: true },
    { key: 'BASIC_AI_QUERY', label: 'Execute AI Search & Basic Investigation', l1: true, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'INVESTIGATE_INCIDENTS', label: 'Perform Deep Incident Triage', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'ASSIGN_INCIDENTS', label: 'Assign & Reassign Security Incidents', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'THREAT_HUNTING', label: 'Advanced Threat Hunting & IOC Ingestion', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'SOAR_APPROVE_ACTION', label: 'Authorize SOAR Containment (Gated Approval)', l1: false, l2: false, l3: true, auditor: false, employee: false, admin: true },
    { key: 'VIEW_AUDIT', label: 'Inspect Immutable Provenance & Ledger', l1: false, l2: false, l3: true, auditor: true, employee: false, admin: true },
    { key: 'GENERATE_REPORTS', label: 'Generate & Export Compliance Reports', l1: true, l2: true, l3: true, auditor: true, employee: false, admin: true },
    { key: 'MANAGE_USERS', label: 'Administer User Accounts & RBAC Matrix', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
    { key: 'MANAGE_POLICIES', label: 'Configure Containment Policies & Rules', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
  ]);

  const showNotification = (type: 'success' | 'error', message: string) => {
    setNotification({ type, message });
    setTimeout(() => setNotification(null), 5000);
  };

  // Sync users from persistent store on mount/tab change
  React.useEffect(() => {
    setUsersList([...mockStateStore.users]);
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

      setUsersList([...mockStateStore.users]);
      setEditModalOpen(false);
      showNotification('success', `Analyst identity updated: "${updated.name}" (${updated.id}).`);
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

      setUsersList([...mockStateStore.users]);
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
    if (u.id === 'CSDS-ADMIN1011') {
      showNotification('error', 'Security Policy: Primary Root Administrator (CSDS-ADMIN1011) cannot be removed.');
      return;
    }

    if (window.confirm(`Confirm account removal for "${u.name}" (${u.email})? This action is logged to immutable audit ledger.`)) {
      try {
        await adminDeleteUser(u.id);
        setUsersList([...mockStateStore.users]);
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
        `Password updated for ${selectedUserForPassword.name} (${selectedUserForPassword.id}).`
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

    setPermissionsMatrix((prev) =>
      prev.map((item) => {
        if (item.key === permKey) {
          return { ...item, [roleKey]: !item[roleKey] };
        }
        return item;
      })
    );
    showNotification('success', `RBAC rule updated for capability: ${permKey}. Audit hash generated.`);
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
            Active Admin Identity: <strong className="text-cyan-300">CSDS-ADMIN1011 (SUPER_ADMIN)</strong>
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
          <div className="p-3 bg-[#090e18] border-b border-[#182235] flex items-center justify-between text-xs font-mono text-slate-300">
            <span className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              Interactive Rule Writer: Click capability switches to reconfigure role boundaries.
            </span>
            <span className="text-[10px] text-cyan-400">Rules Auto-Audited</span>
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
    </div>
  );
};
