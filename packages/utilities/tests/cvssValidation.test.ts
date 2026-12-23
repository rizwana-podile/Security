import { describe, it, expect } from 'vitest';
import { calculateCVSSv31, getCVSSSeverity } from '../src/index';
import { VulnerabilitySeverity } from '@secureguard/types';

describe('CVSS v3.1 input validation & severity guards', () => {
  it('throws explicit error instead of producing NaN on invalid metric values', () => {
    expect(() =>
      calculateCVSSv31({
        attackVector: 'INVALID' as any,
        attackComplexity: 'LOW',
        privilegesRequired: 'NONE',
        userInteraction: 'NONE',
        scope: 'UNCHANGED',
        confidentialityImpact: 'HIGH',
        integrityImpact: 'HIGH',
        availabilityImpact: 'HIGH',
      })
    ).toThrow(/Invalid CVSS v3\.1 metric/i);

    expect(() =>
      calculateCVSSv31({
        attackVector: 'NETWORK',
        attackComplexity: 'LOW',
        privilegesRequired: 'NONE',
        userInteraction: 'NONE',
        scope: 'BOGUS' as any,
        confidentialityImpact: 'HIGH',
        integrityImpact: 'HIGH',
        availabilityImpact: 'HIGH',
      })
    ).toThrow(/Invalid CVSS v3\.1 metric/i);
  });

  it('handles NaN and negative scores safely in getCVSSSeverity', () => {
    expect(getCVSSSeverity(Number.NaN)).toBe(VulnerabilitySeverity.NONE);
    expect(getCVSSSeverity(-3)).toBe(VulnerabilitySeverity.NONE);
    expect(getCVSSSeverity(9.8)).toBe(VulnerabilitySeverity.CRITICAL);
  });
});
