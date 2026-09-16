import { describe, it, expect, beforeEach } from 'vitest';
import {
  validateUserId,
  validatePassword,
  generateSignedJwt,
  verifySignedJwt,
  getAccountLockoutStatus,
  recordFailedLoginAttempt,
  clearFailedLoginAttempts,
} from './security';
import { User } from '../types';

describe('Security and OWASP Controls', () => {
  const store: Record<string, string> = {};
  beforeEach(() => {
    Object.keys(store).forEach((k) => delete store[k]);
    globalThis.localStorage = {
      getItem: (k: string) => store[k] ?? null,
      setItem: (k: string, v: string) => { store[k] = String(v); },
      removeItem: (k: string) => { delete store[k]; },
      clear: () => { Object.keys(store).forEach((k) => delete store[k]); },
      key: (i: number) => Object.keys(store)[i] ?? null,
      length: Object.keys(store).length,
    } as Storage;
  });

  describe('validateUserId', () => {
    it('approves clean valid user IDs and emails', () => {
      expect(validateUserId('CSDS-ADMIN1011').valid).toBe(true);
      expect(validateUserId('csds-admin1011@cybershark.defense').valid).toBe(true);
      expect(validateUserId('liam.vance@cybershark.defense').valid).toBe(true);
    });

    it('rejects empty or whitespace user ID', () => {
      expect(validateUserId('').valid).toBe(false);
      expect(validateUserId('   ').valid).toBe(false);
    });

    it('rejects SQL comment and injection sequences', () => {
      const sqlCommentResult = validateUserId('admin--');
      expect(sqlCommentResult.valid).toBe(false);
      expect(sqlCommentResult.matchedProhibited).toBe('--');

      const blockCommentResult = validateUserId('admin/*comment*/');
      expect(blockCommentResult.valid).toBe(false);

      const unionSelectResult = validateUserId('admin UNION SELECT * FROM users');
      expect(unionSelectResult.valid).toBe(false);
    });

    it('rejects prohibited characters (?, #, <, >, quotes, semicolon)', () => {
      expect(validateUserId("admin' OR 1=1").valid).toBe(false);
      expect(validateUserId('user<script>').valid).toBe(false);
      expect(validateUserId('user;drop').valid).toBe(false);
    });
  });

  describe('validatePassword', () => {
    it('validates a strong compliant password', () => {
      const result = validatePassword('@lpucap1970');
      expect(result.valid).toBe(true);
      expect(result.strengthScore).toBeGreaterThanOrEqual(3);
    });

    it('rejects passwords with prohibited characters like quotes, dashes, question marks', () => {
      const dashResult = validatePassword('My-Password123!');
      expect(dashResult.valid).toBe(false);
      expect(dashResult.matchedProhibited).toBe('-');

      const questionResult = validatePassword('Pass1234?');
      expect(questionResult.valid).toBe(false);
      expect(questionResult.matchedProhibited).toBe('?');
    });

    it('rejects passwords shorter than 8 characters', () => {
      const shortResult = validatePassword('Ab1@');
      expect(shortResult.valid).toBe(false);
      expect(shortResult.error).toContain('at least 8 characters');
    });
  });

  describe('JWT Token Generation & Verification', () => {
    const mockUser: User = {
      id: 'USR-001',
      name: 'Super Admin',
      email: 'admin@cybershark.defense',
      role: 'SUPER_ADMIN',
      status: 'ACTIVE',
      department: 'SecOps',
      permissions: ['MANAGE_USERS', 'MANAGE_SETTINGS'],
      avatarUrl: 'https://avatar.test',
      lastLogin: new Date().toISOString(),
    };

    it('generates a valid 3-part signed JWT string', async () => {
      const token = await generateSignedJwt(mockUser);
      expect(token).toBeDefined();
      const parts = token.split('.');
      expect(parts.length).toBe(3);
    });

    it('verifies a signed JWT token correctly', async () => {
      const token = await generateSignedJwt(mockUser);
      const verification = await verifySignedJwt(token);
      expect(verification.valid).toBe(true);
      expect(verification.payload?.sub).toBe('USR-001');
      expect(verification.payload?.role).toBe('SUPER_ADMIN');
    });

    it('rejects a tampered JWT token', async () => {
      const token = await generateSignedJwt(mockUser);
      const tampered = token.slice(0, -4) + 'abcd';
      const verification = await verifySignedJwt(tampered);
      expect(verification.valid).toBe(false);
    });
  });

  describe('Account Lockout (OWASP A07)', () => {
    const testUser = 'target_user@cybershark.defense';

    it('initial status is unlocked with 5 remaining attempts', () => {
      const status = getAccountLockoutStatus(testUser);
      expect(status.isLocked).toBe(false);
      expect(status.remainingAttempts).toBe(5);
    });

    it('locks account after 5 consecutive failed attempts', () => {
      for (let i = 1; i <= 4; i++) {
        const attempt = recordFailedLoginAttempt(testUser);
        expect(attempt.isLocked).toBe(false);
        expect(attempt.remainingAttempts).toBe(5 - i);
      }

      const fifthAttempt = recordFailedLoginAttempt(testUser);
      expect(fifthAttempt.isLocked).toBe(true);
      expect(fifthAttempt.remainingAttempts).toBe(0);

      const statusAfter = getAccountLockoutStatus(testUser);
      expect(statusAfter.isLocked).toBe(true);
    });

    it('clears lockout on successful reset', () => {
      recordFailedLoginAttempt(testUser);
      recordFailedLoginAttempt(testUser);
      clearFailedLoginAttempts(testUser);

      const status = getAccountLockoutStatus(testUser);
      expect(status.isLocked).toBe(false);
      expect(status.attemptsCount).toBe(0);
      expect(status.remainingAttempts).toBe(5);
    });
  });
});
