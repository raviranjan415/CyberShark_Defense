import { create } from 'zustand';
import { User, UserRole, Permission } from '../types';
import { authApi, AdminCreateUserData } from '../services/api/auth';

interface AuthState {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
  initializeAuth: () => Promise<void>;
  login: (identifier: string, password: string, rememberDevice?: boolean) => Promise<void>;
  logout: () => Promise<void>;
  clearError: () => void;
  hasPermission: (permission: Permission) => boolean;
  hasRole: (roles: UserRole[]) => boolean;
  
  // Admin User Governance
  adminCreateUser: (userData: AdminCreateUserData, initialPassword: string) => Promise<User>;
  adminUpdateUser: (targetUserId: string, updates: Partial<User>) => Promise<User>;
  adminDeleteUser: (userId: string) => Promise<boolean>;
  adminChangePassword: (targetUserId: string, newPassword: string) => Promise<boolean>;
  adminUpdatePermissions: (targetUserId: string, permissions: Permission[]) => Promise<User | null>;
}

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  isAuthenticated: false,
  isLoading: true, // starts loading to verify existing JWT session
  error: null,

  clearError: () => set({ error: null }),

  initializeAuth: async () => {
    try {
      set({ isLoading: true, error: null });
      const user = await authApi.getCurrentUser();
      set({ user, isAuthenticated: !!user, isLoading: false });
    } catch {
      set({ user: null, isAuthenticated: false, isLoading: false });
    }
  },

  login: async (identifier: string, password: string, rememberDevice?: boolean) => {
    try {
      set({ isLoading: true, error: null });
      const session = await authApi.login({ identifier, password, rememberDevice });
      set({ user: session.user, isAuthenticated: true, isLoading: false, error: null });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      set({ error: msg, isLoading: false });
      throw err;
    }
  },

  logout: async () => {
    await authApi.logout();
    set({ user: null, isAuthenticated: false, error: null });
  },

  hasPermission: (permission: Permission) => {
    const user = get().user;
    if (!user) return false;
    if (user.role === 'SUPER_ADMIN') return true;
    return user.permissions.includes(permission);
  },

  hasRole: (roles: UserRole[]) => {
    const user = get().user;
    if (!user) return false;
    return roles.includes(user.role);
  },

  // Admin Governance Actions
  adminCreateUser: async (userData: AdminCreateUserData, initialPassword: string) => {
    const currentUser = get().user;
    if (!currentUser || currentUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator (CSDS-ADMIN1011) can provision accounts.');
    }
    return await authApi.adminCreateUser(currentUser, userData, initialPassword);
  },

  adminUpdateUser: async (targetUserId: string, updates: Partial<User>) => {
    const currentUser = get().user;
    if (!currentUser || currentUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator (CSDS-ADMIN1011) can update user profiles.');
    }
    const updated = await authApi.adminUpdateUser(currentUser, targetUserId, updates);
    // If the admin edited themselves, sync the current user in state
    if (currentUser.id === targetUserId) {
      set({ user: updated });
    }
    return updated;
  },

  adminDeleteUser: async (userId: string) => {
    const currentUser = get().user;
    if (!currentUser || currentUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator (CSDS-ADMIN1011) can remove accounts.');
    }
    return await authApi.adminDeleteUser(currentUser, userId);
  },

  adminChangePassword: async (targetUserId: string, newPassword: string) => {
    const currentUser = get().user;
    if (!currentUser || currentUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator (CSDS-ADMIN1011) can change user credentials.');
    }
    return await authApi.adminChangePassword(currentUser, targetUserId, newPassword);
  },

  adminUpdatePermissions: async (targetUserId: string, permissions: Permission[]) => {
    const currentUser = get().user;
    if (!currentUser || currentUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator (CSDS-ADMIN1011) can modify access policies.');
    }
    return await authApi.adminUpdatePermissions(currentUser, targetUserId, permissions);
  },
}));
