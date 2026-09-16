import { describe, it, expect } from 'vitest';
import { generateSha256, generateSyncHash, verifyIntegrityHash } from './crypto';

describe('crypto utilities', () => {
  it('generates a valid 64-character SHA-256 hex string', async () => {
    const hash = await generateSha256('test-security-payload');
    expect(hash).toBeDefined();
    expect(hash.length).toBe(64);
    expect(typeof hash).toBe('string');
    // Ensure deterministic hashing
    const hash2 = await generateSha256('test-security-payload');
    expect(hash).toBe(hash2);
  });

  it('generates consistent synchronous hash with sha256 prefix', () => {
    const syncHash = generateSyncHash('sample-evidence-id-1234');
    expect(syncHash).toMatch(/^sha256:[a-f0-9]{60,}$/);
  });

  it('verifies integrity hash format correctly', () => {
    const validHash = 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    expect(verifyIntegrityHash('EV-100', validHash)).toBe(true);

    const invalidHash = 'md5:123456';
    expect(verifyIntegrityHash('EV-100', invalidHash)).toBe(false);

    expect(verifyIntegrityHash('EV-100', '')).toBe(false);
  });
});
