import { describe, it, expect } from 'vitest';
import { MITRE_TACTICS, SAMPLE_MITRE_TECHNIQUES } from './mitre';

describe('MITRE ATT&CK Matrix Data', () => {
  it('contains expected enterprise tactics', () => {
    expect(MITRE_TACTICS).toContain('Initial Access');
    expect(MITRE_TACTICS).toContain('Execution');
    expect(MITRE_TACTICS).toContain('Command & Control');
    expect(MITRE_TACTICS).toContain('Privilege Escalation');
    expect(MITRE_TACTICS.length).toBeGreaterThanOrEqual(11);
  });

  it('validates that sample techniques have required properties', () => {
    expect(SAMPLE_MITRE_TECHNIQUES.length).toBeGreaterThan(0);

    SAMPLE_MITRE_TECHNIQUES.forEach((technique) => {
      expect(technique.id).toMatch(/^T\d+(\.\d+)?$/);
      expect(technique.name.length).toBeGreaterThan(0);
      expect(MITRE_TACTICS).toContain(technique.tactic);
      expect(technique.aiExplanation).toBeDefined();
      expect(Array.isArray(technique.relatedIncidentIds)).toBe(true);
      expect(Array.isArray(technique.evidenceIds)).toBe(true);
    });
  });
});
