import { apiClient, USE_MOCK_API } from './client';
import { User, AuthSession, Permission, UserRole } from '../../types';
import { mockStateStore, INITIAL_PASSWORDS, loadStoredUsers, loadStoredPasswords } from '../mock/mockStore';
import {
  validateUserId,
  validatePassword,
  generateSignedJwt,
  verifySignedJwt,
  getAccountLockoutStatus,
  recordFailedLoginAttempt,
  clearFailedLoginAttempts,
} from '../../utils/security';

export interface LoginCredentials {
  identifier: string; // Supports Security ID, Analyst ID, or email
  password: string;
  rememberDevice?: boolean;
}

export interface AdminCreateUserData {
  id?: string;
  name: string;
  email: string;
  role: UserRole;
  department: string;
  permissions?: Permission[];
}

export const authApi = {
  async login(credentials: LoginCredentials): Promise<AuthSession> {
    const { identifier, password } = credentials;

    // 1. Validate User ID / Identifier against Prohibited Injection Characters
    const userValidation = validateUserId(identifier);
    if (!userValidation.valid) {
      throw new Error(userValidation.error || 'Invalid User ID format.');
    }

    // 2. Validate Password against Prohibited Characters ("-", "?", "--", "#", "<", ">")
    const passValidation = validatePassword(password);
    if (!passValidation.valid) {
      throw new Error(passValidation.error || 'Invalid Password format.');
    }

    // 3. Check Account Lockout / Brute-Force Rate Limiting (OWASP A07)
    const lockoutStatus = getAccountLockoutStatus(identifier);
    if (lockoutStatus.isLocked) {
      throw new Error(
        `Account Locked: Too many failed attempts. Try again in ${lockoutStatus.lockoutRemainingMinutes} minute(s) per Zero-Trust Defense Policy.`
      );
    }

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 450));
      const normId = identifier.trim().toLowerCase();

      // Refresh mock store state from persistent storage
      mockStateStore.users = loadStoredUsers();
      mockStateStore.userPasswords = loadStoredPasswords();

      // Retrieve expected custom/persisted password (internally syncs persistent storage)
      const customPassword = mockStateStore.getUserPassword(normId);

      // Find user by ID, Email, or Name
      const user = mockStateStore.users.find(
        (u) =>
          u.id.toLowerCase() === normId ||
          u.email.toLowerCase() === normId ||
          u.name.toLowerCase() === normId
      );

      // Default baseline password for this account
      const defaultPassword =
        INITIAL_PASSWORDS[normId] ||
        (user ? INITIAL_PASSWORDS[user.id.toLowerCase()] : undefined) ||
        (user ? INITIAL_PASSWORDS[user.email.toLowerCase()] : undefined) ||
        (user ? INITIAL_PASSWORDS[user.name.toLowerCase()] : undefined);

      // If user has a custom edited password, that is authoritative; otherwise default baseline
      const expectedPassword = customPassword || defaultPassword;

      const isPasswordValid = Boolean(
        user &&
        expectedPassword &&
        (password === expectedPassword || password.trim() === expectedPassword.trim())
      );

      // Check user existence and password
      if (!user || !isPasswordValid) {
        const attemptResult = recordFailedLoginAttempt(identifier);
        if (user) {
          recordFailedLoginAttempt(user.id);
          recordFailedLoginAttempt(user.email);
        }
        
        // Audit log failed login
        mockStateStore.auditLogs.unshift({
          id: `AUD-${(mockStateStore.auditLogs.length + 1).toString().padStart(3, '0')}`,
          timestamp: new Date().toISOString(),
          actor: identifier,
          actorRole: 'ANONYMOUS',
          action: 'FAILED_AUTHENTICATION_ATTEMPT',
          entityType: 'AuthenticationSession',
          entityId: identifier,
          evidenceId: 'EV-10234',
          hashSha256: `sha256:auth_fail_${Date.now()}`,
          status: 'VERIFIED',
          metadata: { remainingAttempts: attemptResult.remainingAttempts },
        });

        if (attemptResult.isLocked) {
          throw new Error(
            'Security Alert: Maximum authentication attempts exceeded. Account is locked for 15 minutes.'
          );
        }

        throw new Error(
          `Authentication failed: Invalid credentials. ${attemptResult.remainingAttempts} attempt(s) remaining.`
        );
      }

      // Successful Authentication -> Clear failed attempts
      clearFailedLoginAttempts(identifier);
      clearFailedLoginAttempts(user.id);
      clearFailedLoginAttempts(user.email);

      // Update user last login
      user.lastLogin = new Date().toISOString();

      // Generate HMAC-SHA256 Signed JWT Token
      const token = await generateSignedJwt(user, 8 * 3600);
      const session: AuthSession = {
        user,
        token,
        expiresAt: new Date(Date.now() + 8 * 3600 * 1000).toISOString(),
      };

      sessionStorage.setItem('cybershark_token', session.token);
      if (credentials.rememberDevice) {
        localStorage.setItem('cybershark_token', session.token);
      }

      // Audit Log Success
      mockStateStore.auditLogs.unshift({
        id: `AUD-${(mockStateStore.auditLogs.length + 1).toString().padStart(3, '0')}`,
        timestamp: new Date().toISOString(),
        actor: user.name,
        actorRole: user.role,
        action: `AUTHENTICATION_SUCCESS_${user.id}`,
        entityType: 'AuthenticationSession',
        entityId: user.id,
        evidenceId: 'EV-10234',
        hashSha256: `sha256:auth_succ_${Date.now()}`,
        status: 'VERIFIED',
        metadata: { role: user.role, sessionExp: session.expiresAt },
      });

      return session;
    }

    const response = await apiClient.post<AuthSession>('/auth/login', credentials);
    return response.data;
  },

  async getCurrentUser(): Promise<User | null> {
    const token = sessionStorage.getItem('cybershark_token') || localStorage.getItem('cybershark_token');
    if (!token) return null;

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 150));
      const verification = await verifySignedJwt(token);
      if (!verification.valid || !verification.payload) {
        sessionStorage.removeItem('cybershark_token');
        localStorage.removeItem('cybershark_token');
        return null;
      }

      mockStateStore.users = loadStoredUsers();
      const user = mockStateStore.users.find((u) => u.id === verification.payload?.id);
      return user || null;
    }

    try {
      const response = await apiClient.get<User>('/auth/me');
      return response.data;
    } catch {
      return null;
    }
  },

  async logout(): Promise<void> {
    sessionStorage.removeItem('cybershark_token');
    localStorage.removeItem('cybershark_token');
    if (!USE_MOCK_API) {
      try {
        await apiClient.post('/auth/logout');
      } catch {
        // Continue cleanup
      }
    }
  },

  // ==========================================================================
  // ADMIN-ONLY USER & PERMISSION MANAGEMENT (OWASP A01 & A04)
  // ==========================================================================

  async adminCreateUser(adminUser: User, data: AdminCreateUserData, initialPassword: string): Promise<User> {
    // 1. Verify caller is Super Admin
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator is permitted to provision new users.');
    }

    // 2. Validate User ID / Email
    const emailValidation = validateUserId(data.email);
    if (!emailValidation.valid) {
      throw new Error(emailValidation.error);
    }
    if (data.id) {
      const idValidation = validateUserId(data.id);
      if (!idValidation.valid) throw new Error(idValidation.error);
    }

    // 3. Validate Initial Password
    const passValidation = validatePassword(initialPassword);
    if (!passValidation.valid) {
      throw new Error(passValidation.error);
    }

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 300));
      return mockStateStore.adminCreateUser(adminUser, data, initialPassword);
    }

    const response = await apiClient.post<User>('/admin/users', { ...data, password: initialPassword });
    return response.data;
  },

  async adminUpdateUser(adminUser: User, targetUserId: string, updates: Partial<User>): Promise<User> {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator has permission to edit employee names and profiles.');
    }

    if (updates.email) {
      const emailValidation = validateUserId(updates.email);
      if (!emailValidation.valid) throw new Error(emailValidation.error);
    }

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 250));
      return mockStateStore.adminUpdateUser(adminUser, targetUserId, updates);
    }

    const response = await apiClient.put<User>(`/admin/users/${targetUserId}`, updates);
    return response.data;
  },

  async adminDeleteUser(adminUser: User, targetUserId: string): Promise<boolean> {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator can remove users.');
    }

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 300));
      return mockStateStore.adminDeleteUser(adminUser, targetUserId);
    }

    await apiClient.delete(`/admin/users/${targetUserId}`);
    return true;
  },

  async adminChangePassword(adminUser: User, targetUserId: string, newPassword: string): Promise<boolean> {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator can change user passwords.');
    }

    const passValidation = validatePassword(newPassword);
    if (!passValidation.valid) {
      throw new Error(passValidation.error);
    }

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 300));
      return mockStateStore.adminChangeUserPassword(adminUser, targetUserId, newPassword);
    }

    await apiClient.post(`/admin/users/${targetUserId}/password`, { password: newPassword });
    return true;
  },

  async adminUpdatePermissions(adminUser: User, targetUserId: string, permissions: Permission[]): Promise<User | null> {
    if (adminUser.role !== 'SUPER_ADMIN') {
      throw new Error('Unauthorized: Only Super Administrator can modify permissions.');
    }

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 200));
      return mockStateStore.adminUpdateUserPermissions(adminUser, targetUserId, permissions);
    }

    const response = await apiClient.put<User>(`/admin/users/${targetUserId}/permissions`, { permissions });
    return response.data;
  },

  async requestPasswordReset(email: string): Promise<{ success: boolean; message: string }> {
    const userVal = validateUserId(email);
    if (!userVal.valid) throw new Error(userVal.error);

    if (USE_MOCK_API) {
      await new Promise((r) => setTimeout(r, 400));
      return {
        success: true,
        message: `Password reset request logged. Per Zero Trust Governance, contact your Security Administrator for credential rotation.`,
      };
    }
    const response = await apiClient.post('/auth/forgot-password', { email });
    return response.data;
  },
};
