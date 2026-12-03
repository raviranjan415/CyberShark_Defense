import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { usersApi, AdminUserUpdatePayload, CreateUserPayload } from '../../services/api/users';
import { useAuthStore } from '../../store/authStore';
import { User, UserRole, Permission } from '../../types';
import { Button } from '../../components/ui/Button';
import { StatusBadge } from '../../components/security/StatusBadge';
import { LoadingSpinner, EmptyState } from '../../components/ui/LoadingStates';
import {
  Users,
  Shield,
  Check,
  X,
  Plus,
  Edit2,
  Trash2,
  Key,
  UserCheck,
  ShieldAlert,
  Save,
  Lock,
  Copy,
  RefreshCw,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const UsersPage: React.FC = () => {
  const queryClient = useQueryClient();
  const { user: currentUser } = useAuthStore();
  const isAdmin = currentUser?.role === 'SUPER_ADMIN';

  const [activeTab, setActiveTab] = useState<'users' | 'matrix'>('users');
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [resetPasswordUser, setResetPasswordUser] = useState<User | null>(null);
  const [resetPasswordVal, setResetPasswordVal] = useState('');
  const [copiedPassword, setCopiedPassword] = useState(false);
  const [isGeneratingPassword, setIsGeneratingPassword] = useState(false);
  const [actionMessage, setActionMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Form states for Edit User Modal
  const [editForm, setEditForm] = useState<{
    newUserId: string;
    name: string;
    email: string;
    password: string;
    role: UserRole;
    status: 'ACTIVE' | 'SUSPENDED' | 'LOCKED';
    department: string;
  }>({
    newUserId: '',
    name: '',
    email: '',
    password: '',
    role: 'L1_ANALYST',
    status: 'ACTIVE',
    department: '',
  });

  // Form states for Create User Modal
  const [createForm, setCreateForm] = useState<CreateUserPayload>({
    userId: '',
    name: '',
    email: '',
    password: '',
    role: 'L1_ANALYST',
    department: 'Security Operations',
  });

  const { data: users, isLoading, error, refetch } = useQuery({
    queryKey: ['users-list'],
    queryFn: () => usersApi.getUsers(),
    retry: false,
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: AdminUserUpdatePayload }) =>
      usersApi.updateUser(id, payload),
    onSuccess: (updated) => {
      queryClient.invalidateQueries({ queryKey: ['users-list'] });
      setEditingUser(null);
      setActionMessage({
        type: 'success',
        text: `Successfully updated user ${updated.id} (${updated.name}).`,
      });
      setTimeout(() => setActionMessage(null), 4000);
    },
    onError: (err: any) => {
      const msg = err.response?.data?.detail || 'Failed to update user profile.';
      setActionMessage({ type: 'error', text: msg });
    },
  });

  const createMutation = useMutation({
    mutationFn: (payload: CreateUserPayload) => usersApi.createUser(payload),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['users-list'] });
      setShowCreateModal(false);
      setCreateForm({
        userId: '',
        name: '',
        email: '',
        password: '',
        role: 'L1_ANALYST',
        department: 'Security Operations',
      });
      setActionMessage({
        type: 'success',
        text: `Successfully provisioned new analyst ${created.id} (${created.name}).`,
      });
      setTimeout(() => setActionMessage(null), 4000);
    },
    onError: (err: any) => {
      const msg = err.response?.data?.detail || 'Failed to create user.';
      setActionMessage({ type: 'error', text: msg });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => usersApi.deleteUser(id),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['users-list'] });
      setActionMessage({
        type: 'success',
        text: `Account ${res.userId} deleted.`,
      });
      setTimeout(() => setActionMessage(null), 4000);
    },
    onError: (err: any) => {
      const msg = err.response?.data?.detail || 'Failed to delete user.';
      setActionMessage({ type: 'error', text: msg });
    },
  });

  const resetPasswordMutation = useMutation({
    mutationFn: ({ id, newPassword }: { id: string; newPassword: string }) =>
      usersApi.resetPassword(id, newPassword),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['users-list'] });
      setResetPasswordUser(null);
      setResetPasswordVal('');
      setActionMessage({
        type: 'success',
        text: res.message || 'Password successfully updated and active sessions invalidated.',
      });
      setTimeout(() => setActionMessage(null), 4000);
    },
    onError: (err: any) => {
      setActionMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to update user password.',
      });
    },
  });

  const generateStrongPassword = async (): Promise<string> => {
    setIsGeneratingPassword(true);
    try {
      const res = await usersApi.generatePassword();
      return res.generatedPassword;
    } catch {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*';
      const array = new Uint32Array(16);
      window.crypto.getRandomValues(array);
      return Array.from(array, (x) => chars[x % chars.length]).join('');
    } finally {
      setIsGeneratingPassword(false);
    }
  };

  const openEditModal = (u: User) => {
    setEditingUser(u);
    setEditForm({
      newUserId: u.id,
      name: u.name,
      email: u.email,
      password: '',
      role: u.role,
      status: u.status as any,
      department: u.department,
    });
    setActionMessage(null);
  };

  const permissionsList: Array<{
    key: Permission;
    label: string;
    l1: boolean;
    l2: boolean;
    l3: boolean;
    auditor: boolean;
    employee: boolean;
    admin: boolean;
  }> = [
    { key: 'VIEW_ALERTS', label: 'View Alerts & Live Telemetry', l1: true, l2: true, l3: true, auditor: false, employee: true, admin: true },
    { key: 'VIEW_LOGS', label: 'Query Historical Logs Explorer', l1: true, l2: true, l3: true, auditor: true, employee: false, admin: true },
    { key: 'BASIC_AI_QUERY', label: 'Execute AI Search & Basic Investigation', l1: true, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'INVESTIGATE_INCIDENTS', label: 'Perform Deep Incident Triage', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'ASSIGN_INCIDENTS', label: 'Assign & Reassign Security Incidents', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'THREAT_HUNTING', label: 'Advanced Threat Hunting & IOC Ingestion', l1: false, l2: true, l3: true, auditor: false, employee: false, admin: true },
    { key: 'SOAR_APPROVE_ACTION', label: 'Authorize SOAR Containment (Gated Approval)', l1: false, l2: false, l3: true, auditor: false, employee: false, admin: true },
    { key: 'VIEW_AUDIT', label: 'Inspect Immutable Provenance & Ledger', l1: false, l2: false, l3: true, auditor: true, employee: false, admin: true },
    { key: 'GENERATE_REPORTS', label: 'Generate & Export Compliance Reports', l1: true, l2: true, l3: true, auditor: true, employee: false, admin: true },
    { key: 'MANAGE_USERS', label: 'Administer User Accounts & Change Credentials', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
    { key: 'MANAGE_POLICIES', label: 'Configure Containment Policies & Rules', l1: false, l2: false, l3: false, auditor: false, employee: false, admin: true },
  ];

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-4 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyan-950/60 border border-cyan-800/80 rounded text-cyan-400">
            <Users className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide flex items-center gap-2">
              IDENTITY & ACCESS MANAGEMENT (IAM / RBAC)
              {isAdmin && (
                <span className="text-[10px] px-2 py-0.5 bg-cyan-900/60 border border-cyan-700/80 text-cyan-200 rounded font-normal">
                  Administrator Privileges Active
                </span>
              )}
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Strict server-side role boundary enforcement. Super Administrators have exclusive authority to modify user IDs, names, emails, and credentials.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-xs">
          {isAdmin && activeTab === 'users' && (
            <Button
              variant="primary"
              size="xs"
              onClick={() => {
                setShowCreateModal(true);
                setActionMessage(null);
              }}
              className="flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              Provision User
            </Button>
          )}
          <Button
            variant={activeTab === 'users' ? 'primary' : 'secondary'}
            size="xs"
            onClick={() => setActiveTab('users')}
          >
            User Directory
          </Button>
          <Button
            variant={activeTab === 'matrix' ? 'primary' : 'secondary'}
            size="xs"
            onClick={() => setActiveTab('matrix')}
          >
            RBAC Permission Matrix
          </Button>
        </div>
      </div>

      {/* Action Notification Banner */}
      {actionMessage && (
        <div
          className={cn(
            'p-3 rounded-lg border text-xs font-mono flex items-center justify-between animate-fadeIn',
            actionMessage.type === 'success'
              ? 'bg-emerald-950/50 border-emerald-800/80 text-emerald-200'
              : 'bg-red-950/50 border-red-800/80 text-red-200'
          )}
        >
          <div className="flex items-center gap-2">
            {actionMessage.type === 'success' ? (
              <Check className="w-4 h-4 text-emerald-400" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-red-400" />
            )}
            <span>{actionMessage.text}</span>
          </div>
          <button
            onClick={() => setActionMessage(null)}
            className="text-slate-400 hover:text-slate-200"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* User Directory Tab */}
      {activeTab === 'users' && (
        <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
          {isLoading ? (
            <div className="p-8">
              <LoadingSpinner size="lg" text="Retrieving verified user accounts..." />
            </div>
          ) : error ? (
            <div className="p-6 m-4 bg-red-950/60 border border-red-800 rounded-lg text-xs font-mono text-red-200 flex items-center justify-between gap-3">
              <div>
                <div className="font-bold">Failed to Load Identity Directory</div>
                <div>
                  {String((error as any)?.response?.data?.detail || (error as any)?.message || 'Unable to query /users endpoint')}
                </div>
              </div>
              <Button variant="secondary" size="xs" onClick={() => refetch()}>
                Retry
              </Button>
            </div>
          ) : !users || users.length === 0 ? (
            <EmptyState
              title="No Users Found"
              description="No user identity records matched in the tenant directory."
            />
          ) : (
            <table className="w-full text-left font-mono text-xs border-collapse">
              <thead className="bg-[#080d17] border-b border-[#1f2d47] text-slate-400 uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="py-2.5 px-3">User ID</th>
                  <th className="py-2.5 px-3">Analyst Name</th>
                  <th className="py-2.5 px-3">Email Address</th>
                  <th className="py-2.5 px-3">Role</th>
                  <th className="py-2.5 px-3">Department</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182235]/60">
                {users.map((u) => (
                  <tr key={u.id} className="soc-table-row">
                    <td className="py-2.5 px-3 font-mono font-bold text-cyan-400 whitespace-nowrap">
                      {u.id}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-slate-100 whitespace-nowrap">
                      {u.name}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{u.email}</td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={cn(
                          'text-[10px] px-2 py-0.5 rounded font-semibold border',
                          u.role === 'SUPER_ADMIN'
                            ? 'bg-purple-950/70 border-purple-800 text-purple-300'
                            : u.role === 'L3_ANALYST'
                            ? 'bg-red-950/70 border-red-800 text-red-300'
                            : u.role === 'L2_ANALYST'
                            ? 'bg-amber-950/70 border-amber-800 text-amber-300'
                            : u.role === 'L1_ANALYST'
                            ? 'bg-cyan-950/70 border-cyan-800 text-cyan-300'
                            : 'bg-slate-900 border-slate-700 text-slate-300'
                        )}
                      >
                        {u.role.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap font-sans">{u.department}</td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <StatusBadge status={u.status} size="xs" />
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      {isAdmin ? (
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            onClick={() => openEditModal(u)}
                            className="px-2 py-1 bg-[#121c2e] hover:bg-[#1a2740] border border-[#233554] hover:border-cyan-500/50 text-cyan-300 rounded text-[11px] font-mono flex items-center gap-1 transition-colors"
                            title="Edit User ID, Name, Role or Status"
                          >
                            <Edit2 className="w-3 h-3" />
                            Edit
                          </button>
                          <button
                            onClick={() => {
                              setResetPasswordUser(u);
                              setResetPasswordVal('');
                              setCopiedPassword(false);
                            }}
                            className="px-2 py-1 bg-[#121c2e] hover:bg-[#1a2740] border border-[#233554] hover:border-amber-500/50 text-amber-300 rounded text-[11px] font-mono flex items-center gap-1 transition-colors"
                            title="Admin Password Management & Secure Reset"
                          >
                            <Key className="w-3 h-3" />
                            Password
                          </button>
                          <button
                            onClick={async () => {
                              if (window.confirm(`Revoke all active sessions and force logout for ${u.name} (${u.id})?`)) {
                                try {
                                  const res = await usersApi.revokeSessions(u.id);
                                  setActionMessage({ type: 'success', text: res.message });
                                } catch (err: any) {
                                  setActionMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to revoke sessions.' });
                                }
                              }
                            }}
                            className="px-2 py-1 bg-amber-950/30 hover:bg-amber-900/50 border border-amber-800/40 text-amber-300 rounded text-[11px] font-mono flex items-center gap-1 transition-colors"
                            title="Force Logout / Revoke Active Sessions"
                          >
                            <Lock className="w-3 h-3" />
                            Revoke
                          </button>
                          {u.id !== currentUser?.id && (
                            <button
                              onClick={() => {
                                if (window.confirm(`Permanently remove user account ${u.id} (${u.name})?`)) {
                                  deleteMutation.mutate(u.id);
                                }
                              }}
                              className="px-2 py-1 bg-red-950/30 hover:bg-red-900/50 border border-red-800/40 text-red-300 rounded text-[11px] font-mono flex items-center gap-1 transition-colors"
                              title="Delete User"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="text-[10px] text-slate-600 font-mono italic">
                          Admin Only
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* RBAC Permission Matrix Tab */}
      {activeTab === 'matrix' && (
        <div className="bg-[#0c121e] border border-[#1f2d47] rounded-lg overflow-x-auto shadow-inner">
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
              {permissionsList.map((perm) => (
                <tr key={perm.key} className="soc-table-row">
                  <td className="py-2.5 px-3 text-slate-200 font-sans font-semibold">
                    {perm.label}
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    <Check className="w-4 h-4 text-emerald-400 mx-auto" />
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    {perm.l3 ? <Check className="w-4 h-4 text-emerald-400 mx-auto" /> : <X className="w-4 h-4 text-slate-600 mx-auto" />}
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    {perm.l2 ? <Check className="w-4 h-4 text-emerald-400 mx-auto" /> : <X className="w-4 h-4 text-slate-600 mx-auto" />}
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    {perm.l1 ? <Check className="w-4 h-4 text-emerald-400 mx-auto" /> : <X className="w-4 h-4 text-slate-600 mx-auto" />}
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    {perm.auditor ? <Check className="w-4 h-4 text-emerald-400 mx-auto" /> : <X className="w-4 h-4 text-slate-600 mx-auto" />}
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    {perm.employee ? <Check className="w-4 h-4 text-emerald-400 mx-auto" /> : <X className="w-4 h-4 text-slate-600 mx-auto" />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Admin Edit User Modal */}
      {editingUser && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0c121e] border border-[#233554] rounded-xl shadow-2xl overflow-hidden animate-fadeIn">
            <div className="p-4 bg-[#080d17] border-b border-[#182235] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Edit2 className="w-4 h-4 text-cyan-400" />
                <h2 className="text-xs font-bold font-mono text-slate-100 uppercase tracking-wide">
                  Administer User Account — {editingUser.id}
                </h2>
              </div>
              <button
                onClick={() => setEditingUser(null)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                updateMutation.mutate({
                  id: editingUser.id,
                  payload: {
                    newUserId: editForm.newUserId.trim() || undefined,
                    name: editForm.name.trim() || undefined,
                    email: editForm.email.trim() || undefined,
                    password: editForm.password.trim() || undefined,
                    role: editForm.role,
                    status: editForm.status,
                    department: editForm.department.trim() || undefined,
                  },
                });
              }}
              className="p-5 space-y-3.5 text-xs font-mono"
            >
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">User ID</label>
                  <input
                    type="text"
                    value={editForm.newUserId}
                    onChange={(e) => setEditForm({ ...editForm, newUserId: e.target.value })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                    placeholder="e.g. CSDSADMIN_1011"
                    required
                  />
                </div>
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Full Name</label>
                  <input
                    type="text"
                    value={editForm.name}
                    onChange={(e) => setEditForm({ ...editForm, name: e.target.value })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                    required
                  />
                </div>
              </div>

              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Email Address</label>
                <input
                  type="email"
                  value={editForm.email}
                  onChange={(e) => setEditForm({ ...editForm, email: e.target.value })}
                  className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  required
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[11px] text-slate-400">
                    Reset Password <span className="text-[10px] text-slate-500">(Leave blank to keep current)</span>
                  </label>
                  <button
                    type="button"
                    onClick={async () => {
                      const pw = await generateStrongPassword();
                      setEditForm((prev) => ({ ...prev, password: pw }));
                    }}
                    className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono transition-colors"
                  >
                    <RefreshCw className={cn("w-3 h-3", isGeneratingPassword && "animate-spin")} />
                    Generate
                  </button>
                </div>
                <input
                  type="text"
                  value={editForm.password}
                  onChange={(e) => setEditForm({ ...editForm, password: e.target.value })}
                  className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none placeholder-slate-600"
                  placeholder="Enter new Argon2id password or click generate..."
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Assigned Role</label>
                  <select
                    value={editForm.role}
                    onChange={(e) => setEditForm({ ...editForm, role: e.target.value as UserRole })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="SUPER_ADMIN">SUPER ADMIN</option>
                    <option value="L3_ANALYST">L3 ANALYST</option>
                    <option value="L2_ANALYST">L2 ANALYST</option>
                    <option value="L1_ANALYST">L1 ANALYST</option>
                    <option value="AUDITOR">AUDITOR</option>
                    <option value="EMPLOYEE">EMPLOYEE</option>
                  </select>
                </div>
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Account Status</label>
                  <select
                    value={editForm.status}
                    onChange={(e) => setEditForm({ ...editForm, status: e.target.value as any })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="ACTIVE">ACTIVE</option>
                    <option value="SUSPENDED">SUSPENDED</option>
                    <option value="LOCKED">LOCKED</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Department</label>
                <input
                  type="text"
                  value={editForm.department}
                  onChange={(e) => setEditForm({ ...editForm, department: e.target.value })}
                  className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="pt-2 flex items-center justify-end gap-2 border-t border-[#182235]">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setEditingUser(null)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  isLoading={updateMutation.isPending}
                  className="flex items-center gap-1.5"
                >
                  <Save className="w-3.5 h-3.5" />
                  Save Changes
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Admin Provision User Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0c121e] border border-[#233554] rounded-xl shadow-2xl overflow-hidden animate-fadeIn">
            <div className="p-4 bg-[#080d17] border-b border-[#182235] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Plus className="w-4 h-4 text-cyan-400" />
                <h2 className="text-xs font-bold font-mono text-slate-100 uppercase tracking-wide">
                  Provision New Security Analyst
                </h2>
              </div>
              <button
                onClick={() => setShowCreateModal(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                createMutation.mutate(createForm);
              }}
              className="p-5 space-y-3.5 text-xs font-mono"
            >
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">User ID</label>
                  <input
                    type="text"
                    value={createForm.userId}
                    onChange={(e) => setCreateForm({ ...createForm, userId: e.target.value })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                    placeholder="e.g. CSDSL1_1017"
                    required
                  />
                </div>
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Full Name</label>
                  <input
                    type="text"
                    value={createForm.name}
                    onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                    placeholder="Analyst Name"
                    required
                  />
                </div>
              </div>

              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Email Address</label>
                <input
                  type="email"
                  value={createForm.email}
                  onChange={(e) => setCreateForm({ ...createForm, email: e.target.value })}
                  className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  placeholder="analyst@cybershark.defense"
                  required
                />
              </div>

              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Initial Password</label>
                <input
                  type="password"
                  value={createForm.password}
                  onChange={(e) => setCreateForm({ ...createForm, password: e.target.value })}
                  className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  placeholder="Set initial password..."
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Assigned Role</label>
                  <select
                    value={createForm.role}
                    onChange={(e) => setCreateForm({ ...createForm, role: e.target.value })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="L1_ANALYST">L1 ANALYST</option>
                    <option value="L2_ANALYST">L2 ANALYST</option>
                    <option value="L3_ANALYST">L3 ANALYST</option>
                    <option value="AUDITOR">AUDITOR</option>
                    <option value="EMPLOYEE">EMPLOYEE</option>
                    <option value="SUPER_ADMIN">SUPER ADMIN</option>
                  </select>
                </div>
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Department</label>
                  <input
                    type="text"
                    value={createForm.department}
                    onChange={(e) => setCreateForm({ ...createForm, department: e.target.value })}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="pt-2 flex items-center justify-end gap-2 border-t border-[#182235]">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setShowCreateModal(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  isLoading={createMutation.isPending}
                  className="flex items-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Create User
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* Admin Credential Management & Password Reset Modal */}
      {resetPasswordUser && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#0c121e] border border-[#233554] rounded-xl shadow-2xl overflow-hidden animate-fadeIn">
            <div className="p-4 bg-[#080d17] border-b border-[#182235] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Key className="w-4 h-4 text-amber-400" />
                <h2 className="text-xs font-bold font-mono text-slate-100 uppercase tracking-wide">
                  Encrypted Credential Management
                </h2>
              </div>
              <button
                onClick={() => setResetPasswordUser(null)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (resetPasswordVal.length < 8) {
                  setActionMessage({ type: 'error', text: 'Password must be at least 8 characters long.' });
                  return;
                }
                resetPasswordMutation.mutate({
                  id: resetPasswordUser.id,
                  newPassword: resetPasswordVal,
                });
              }}
              className="p-5 space-y-4 text-xs font-mono"
            >
              <div className="p-3 bg-[#080d17] border border-[#1f2d47] rounded-lg">
                <div className="text-[11px] text-slate-400 mb-1">Target Account</div>
                <div className="text-slate-100 font-bold">{resetPasswordUser.name}</div>
                <div className="text-[11px] text-cyan-400">{resetPasswordUser.id} &bull; {resetPasswordUser.email}</div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[11px] text-slate-400">New Password</label>
                  <button
                    type="button"
                    onClick={async () => {
                      const pw = await generateStrongPassword();
                      setResetPasswordVal(pw);
                      setCopiedPassword(false);
                    }}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono transition-colors"
                  >
                    <RefreshCw className={cn("w-3 h-3", isGeneratingPassword && "animate-spin")} />
                    Generate Strong Password
                  </button>
                </div>
                <div className="relative flex items-center">
                  <input
                    type="text"
                    value={resetPasswordVal}
                    onChange={(e) => {
                      setResetPasswordVal(e.target.value);
                      setCopiedPassword(false);
                    }}
                    className="w-full bg-[#080d17] border border-[#1e2d47] text-slate-100 px-2.5 py-1.5 rounded focus:border-amber-500 focus:outline-none pr-16"
                    placeholder="Enter or generate password..."
                    required
                  />
                  {resetPasswordVal && (
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(resetPasswordVal);
                        setCopiedPassword(true);
                        setTimeout(() => setCopiedPassword(false), 2000);
                      }}
                      className="absolute right-2 px-2 py-0.5 bg-[#1a2740] hover:bg-[#233554] text-slate-300 rounded text-[10px] flex items-center gap-1 border border-[#2e4268]"
                    >
                      {copiedPassword ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" />
                          <span className="text-emerald-400">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>

              <div className="p-2.5 bg-amber-950/20 border border-amber-900/40 rounded text-[11px] text-amber-200/90 leading-relaxed font-sans">
                <span className="font-semibold font-mono text-amber-300">Security Policy: </span>
                Passwords are authenticated with Argon2id (RFC 9106) cryptographic hashing with independent salts. Plaintext is never stored. Applying this change automatically invalidates all active sessions for this account.
              </div>

              <div className="pt-2 flex items-center justify-end gap-2 border-t border-[#182235]">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => setResetPasswordUser(null)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  isLoading={resetPasswordMutation.isPending}
                  className="flex items-center gap-1.5 bg-amber-600 hover:bg-amber-500 text-black font-bold"
                >
                  <Key className="w-3.5 h-3.5" />
                  Save & Invalidate Sessions
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
