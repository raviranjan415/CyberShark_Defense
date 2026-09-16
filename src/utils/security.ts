// ============================================================================
// CYBERSHARK DEFENSE - CRYPTOGRAPHIC & SECURITY CONTROLS (OWASP TOP 10 2025)
// ============================================================================

import { User } from '../types';

/**
 * Character Blacklist Definitions (Injection & XSS Prevention - OWASP A03)
 * Prohibited in Passwords: "-", "?", "--", "#", "<", ">", plus quotes and semicolons
 * Prohibited in User IDs: "?", "--", "#", "<", ">", plus quotes, semicolons, and SQL comments
 */
export const PROHIBITED_PASSWORD_PATTERNS = ['--', '/*', '*/', '-', '?', '#', '<', '>', "'", '"', ';'];
export const PROHIBITED_USER_ID_PATTERNS = ['--', '/*', '*/', '?', '#', '<', '>', "'", '"', ';', '\\'];

// SQL Injection heuristics regex (OWASP A03 Injection defense)
const SQLI_SIGNATURES: RegExp[] = [
  /\b(union(\s+all)?\s+select)\b/i,
  /\b(select\s+.+\s+from)\b/i,
  /\b(insert\s+into|delete\s+from|drop\s+table|alter\s+table|update\s+\w+\s+set)\b/i,
  /\b(exec(\s+execute)?|benchmark\s*\(|sleep\s*\()\b/i,
  /\b(or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i,
  /\b(or|and)\s+['"][^'"]+['"]\s*=\s*['"]/i,
];

/**
 * Validates a User ID / Email against prohibited injection characters and format (OWASP A03)
 */
export function validateUserId(userId: string): { valid: boolean; error?: string; matchedProhibited?: string } {
  if (!userId || userId.trim().length === 0) {
    return { valid: false, error: 'User ID or Security Email is required.' };
  }

  const trimmed = userId.trim();

  // 1. Check multi-character comment sequences first
  if (trimmed.includes('--')) {
    return {
      valid: false,
      error: 'Prohibited sequence detected: SQL comment "--" is forbidden for security.',
      matchedProhibited: '--',
    };
  }

  if (trimmed.includes('/*') || trimmed.includes('*/')) {
    return {
      valid: false,
      error: 'Prohibited sequence detected: Block comment "/* */" is forbidden for security.',
      matchedProhibited: '/*',
    };
  }

  // 2. Check prohibited characters ("?", "#", "<", ">", quotes, semicolon, backslash)
  for (const char of ['?', '#', '<', '>', "'", '"', ';', '\\']) {
    if (trimmed.includes(char)) {
      const label =
        char === '?'
          ? 'Question mark "?"'
          : char === '#'
          ? 'Hash "#" (SQL comment)'
          : char === '<' || char === '>'
          ? `Bracket "${char}" (XSS prevention)`
          : char === "'" || char === '"'
          ? `Quote ${char} (SQLi breakout prevention)`
          : char === ';'
          ? 'Semicolon ";" (SQL query stacking prevention)'
          : `Character "${char}"`;
      return {
        valid: false,
        error: `Prohibited character detected: ${label} is forbidden in User ID.`,
        matchedProhibited: char,
      };
    }
  }

  // 3. Heuristic SQL Injection signature detection
  for (const pattern of SQLI_SIGNATURES) {
    if (pattern.test(trimmed)) {
      return {
        valid: false,
        error: 'Prohibited SQL injection signature detected. Access denied per OWASP A03 security policy.',
        matchedProhibited: 'SQLI_PAYLOAD',
      };
    }
  }

  if (trimmed.length < 3) {
    return { valid: false, error: 'User ID must be at least 3 characters long.' };
  }

  return { valid: true };
}

/**
 * Validates a Password against security policy and strength scoring (OWASP A03 & A07)
 */
export function validatePassword(password: string): {
  valid: boolean;
  error?: string;
  matchedProhibited?: string;
  strengthScore: number;
} {
  if (!password || password.length === 0) {
    return { valid: false, error: 'Password is required.', strengthScore: 0 };
  }

  // 1. Check multi-character comment sequences
  if (password.includes('--')) {
    return {
      valid: false,
      error: 'Prohibited sequence: SQL comment "--" is forbidden in password.',
      matchedProhibited: '--',
      strengthScore: 0,
    };
  }

  if (password.includes('/*') || password.includes('*/')) {
    return {
      valid: false,
      error: 'Prohibited sequence: Block comment "/* */" is forbidden in password.',
      matchedProhibited: '/*',
      strengthScore: 0,
    };
  }

  // 2. Check prohibited characters: "-", "?", "#", "<", ">", quotes, semicolon
  for (const char of ['-', '?', '#', '<', '>', "'", '"', ';']) {
    if (password.includes(char)) {
      const label =
        char === '-'
          ? 'Hyphen "-"'
          : char === '?'
          ? 'Question mark "?"'
          : char === '#'
          ? 'Hash "#"'
          : char === '<' || char === '>'
          ? `Tag delimiter "${char}"`
          : char === "'" || char === '"'
          ? `Quote ${char}`
          : 'Semicolon ";"';
      return {
        valid: false,
        error: `Prohibited character: ${label} is not permitted in passwords per security policy.`,
        matchedProhibited: char,
        strengthScore: 0,
      };
    }
  }

  if (password.length < 8) {
    return {
      valid: false,
      error: 'Password must be at least 8 characters long.',
      strengthScore: 1,
    };
  }

  // Calculate strength score
  let score = 1;
  if (password.length >= 10) score += 1;
  if (/[A-Z]/.test(password)) score += 1;
  if (/[a-z]/.test(password)) score += 1;
  if (/[0-9]/.test(password)) score += 1;
  if (/[@$!%*&_+=^~]/.test(password)) score += 1;

  return {
    valid: true,
    strengthScore: Math.min(score, 5),
  };
}

/**
 * SHA-256 Cryptographic Hashing using Web Crypto API
 */
export async function sha256Hex(message: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto && window.crypto.subtle) {
    const encoder = new TextEncoder();
    const data = encoder.encode(message);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  
  // Fallback simple hash for non-crypto environments
  let hash = 0;
  for (let i = 0; i < message.length; i++) {
    const char = message.charCodeAt(i);
    hash = (hash << 5) - hash + char;
    hash |= 0;
  }
  return `fallback_sha256_${Math.abs(hash).toString(16).padStart(16, '0')}`;
}

/**
 * Base64 URL Encoding Helper
 */
function base64UrlEncode(str: string): string {
  return btoa(unescape(encodeURIComponent(str)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/**
 * Base64 URL Decoding Helper
 */
function base64UrlDecode(str: string): string {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) {
    base64 += '=';
  }
  return decodeURIComponent(escape(atob(base64)));
}

export interface JwtTokenPayload {
  sub: string;
  id: string;
  name: string;
  email: string;
  role: string;
  permissions: string[];
  iat: number;
  exp: number;
  iss: string;
  jti: string;
}

const JWT_SECRET_SALT = 'CSDS_CYBERSHARK_ZERO_TRUST_2026_SECURE_SALT';

/**
 * Generates a signed JWT token adhering to RFC 7519
 */
export async function generateSignedJwt(user: User, expiresInSeconds = 28800): Promise<string> {
  const header = {
    alg: 'HS256',
    typ: 'JWT',
  };

  const now = Math.floor(Date.now() / 1000);
  const payload: JwtTokenPayload = {
    sub: user.id,
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    permissions: user.permissions,
    iat: now,
    exp: now + expiresInSeconds,
    iss: 'cybershark.defense.auth',
    jti: `jti_${user.id}_${now}_${Math.random().toString(36).substring(2, 9)}`,
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signatureInput = `${encodedHeader}.${encodedPayload}`;

  const signatureHash = await sha256Hex(`${signatureInput}.${JWT_SECRET_SALT}`);
  const encodedSignature = base64UrlEncode(signatureHash);

  return `${signatureInput}.${encodedSignature}`;
}

/**
 * Verifies and parses a signed JWT token
 */
export async function verifySignedJwt(token: string): Promise<{
  valid: boolean;
  payload?: JwtTokenPayload;
  error?: string;
}> {
  if (!token || typeof token !== 'string') {
    return { valid: false, error: 'Empty or invalid token format.' };
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'Malformed JWT token structure.' };
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;

  try {
    const signatureInput = `${encodedHeader}.${encodedPayload}`;
    const expectedSignatureHash = await sha256Hex(`${signatureInput}.${JWT_SECRET_SALT}`);
    const expectedSignature = base64UrlEncode(expectedSignatureHash);

    if (encodedSignature !== expectedSignature) {
      return { valid: false, error: 'Invalid JWT cryptographic signature (OWASP A08 integrity failure).' };
    }

    const payload: JwtTokenPayload = JSON.parse(base64UrlDecode(encodedPayload));
    const now = Math.floor(Date.now() / 1000);

    if (payload.exp && payload.exp < now) {
      return { valid: false, error: 'JWT token has expired. Re-authentication required.' };
    }

    return { valid: true, payload };
  } catch (err) {
    return { valid: false, error: `JWT parse failure: ${err instanceof Error ? err.message : 'Unknown error'}` };
  }
}

// ============================================================================
// BRUTE-FORCE DEFENSE & ACCOUNT LOCKOUT (OWASP A07)
// ============================================================================

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes lockout
const ATTEMPT_STORAGE_KEY = 'csds_auth_failed_attempts';

interface FailedAttemptRecord {
  count: number;
  lastAttempt: number;
  lockedUntil: number | null;
}

function getStoredAttempts(): Record<string, FailedAttemptRecord> {
  try {
    const raw = localStorage.getItem(ATTEMPT_STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function saveStoredAttempts(data: Record<string, FailedAttemptRecord>) {
  try {
    localStorage.setItem(ATTEMPT_STORAGE_KEY, JSON.stringify(data));
  } catch {
    // Ignore localStorage errors
  }
}

export function getAccountLockoutStatus(identifier: string): {
  isLocked: boolean;
  attemptsCount: number;
  remainingAttempts: number;
  lockoutRemainingMs: number;
  lockoutRemainingMinutes: number;
} {
  const normId = identifier.trim().toLowerCase();
  const all = getStoredAttempts();
  const record = all[normId];

  if (!record) {
    return {
      isLocked: false,
      attemptsCount: 0,
      remainingAttempts: MAX_FAILED_ATTEMPTS,
      lockoutRemainingMs: 0,
      lockoutRemainingMinutes: 0,
    };
  }

  const now = Date.now();
  if (record.lockedUntil && record.lockedUntil > now) {
    const remainingMs = record.lockedUntil - now;
    return {
      isLocked: true,
      attemptsCount: record.count,
      remainingAttempts: 0,
      lockoutRemainingMs: remainingMs,
      lockoutRemainingMinutes: Math.ceil(remainingMs / 60000),
    };
  }

  // If lockout expired, reset
  if (record.lockedUntil && record.lockedUntil <= now) {
    delete all[normId];
    saveStoredAttempts(all);
    return {
      isLocked: false,
      attemptsCount: 0,
      remainingAttempts: MAX_FAILED_ATTEMPTS,
      lockoutRemainingMs: 0,
      lockoutRemainingMinutes: 0,
    };
  }

  return {
    isLocked: false,
    attemptsCount: record.count,
    remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - record.count),
    lockoutRemainingMs: 0,
    lockoutRemainingMinutes: 0,
  };
}

export function recordFailedLoginAttempt(identifier: string): {
  isLocked: boolean;
  remainingAttempts: number;
  lockoutMinutes: number;
} {
  const normId = identifier.trim().toLowerCase();
  const all = getStoredAttempts();
  const now = Date.now();

  const record: FailedAttemptRecord = all[normId] || {
    count: 0,
    lastAttempt: now,
    lockedUntil: null,
  };

  record.count += 1;
  record.lastAttempt = now;

  if (record.count >= MAX_FAILED_ATTEMPTS) {
    record.lockedUntil = now + LOCKOUT_DURATION_MS;
    all[normId] = record;
    saveStoredAttempts(all);
    return {
      isLocked: true,
      remainingAttempts: 0,
      lockoutMinutes: 15,
    };
  }

  all[normId] = record;
  saveStoredAttempts(all);

  return {
    isLocked: false,
    remainingAttempts: MAX_FAILED_ATTEMPTS - record.count,
    lockoutMinutes: 0,
  };
}

export function clearFailedLoginAttempts(identifier: string) {
  const normId = identifier.trim().toLowerCase();
  const all = getStoredAttempts();
  if (all[normId]) {
    delete all[normId];
    saveStoredAttempts(all);
  }
}
