import { describe, it, expect, beforeEach } from 'vitest';
import { useAuthStore } from './authStore';
import { User } from '../types';

describe('Auth Store RBAC and Permissions', () => {
  beforeEach(() => {
    useAuthStore.setState({
      user: null,
      isAuthenticated: false,
      isLoading: false,
      error: null,
    });
  });

  it('unauthenticated user has no roles or permissions', () => {
    const store = useAuthStore.getState();
    expect(store.isAuthenticated).toBe(false);
    expect(store.hasRole(['SUPER_ADMIN'])).toBe(false);
    expect(store.hasPermission('MANAGE_USERS')).toBe(false);
  });

  it('super admin has all permissions implicitly', () => {
    const adminUser: User = {
      id: 'CSDS-ADMIN1011',
      name: 'Super Admin',
      email: 'admin@cybershark.defense',
      role: 'SUPER_ADMIN',
      status: 'ACTIVE',
      department: 'SecOps',
      permissions: ['MANAGE_USERS'],
      avatarUrl: '',
      lastLogin: new Date().toISOString(),
    };

    useAuthStore.setState({
      user: adminUser,
      isAuthenticated: true,
      isLoading: false,
    });

    const store = useAuthStore.getState();
    expect(store.hasRole(['SUPER_ADMIN'])).toBe(true);
    expect(store.hasRole(['L1_ANALYST'])).toBe(false);
    // Super admin bypasses specific permission checks
    expect(store.hasPermission('MANAGE_USERS')).toBe(true);
    expect(store.hasPermission('SOAR_APPROVE_ACTION')).toBe(true);
  });

  it('analyst only has granted permissions', () => {
    const analystUser: User = {
      id: 'USR-004',
      name: 'L1 Analyst',
      email: 'l1@cybershark.defense',
      role: 'L1_ANALYST',
      status: 'ACTIVE',
      department: 'SOC Operations',
      permissions: ['VIEW_ALERTS', 'VIEW_LOGS'],
      avatarUrl: '',
      lastLogin: new Date().toISOString(),
    };

    useAuthStore.setState({
      user: analystUser,
      isAuthenticated: true,
      isLoading: false,
    });

    const store = useAuthStore.getState();
    expect(store.hasRole(['L1_ANALYST', 'L2_ANALYST'])).toBe(true);
    expect(store.hasPermission('VIEW_ALERTS')).toBe(true);
    expect(store.hasPermission('MANAGE_USERS')).toBe(false);
  });
});
