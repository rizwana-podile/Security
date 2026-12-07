import { describe, it, expect } from 'vitest';
import {
  loginSchema,
  registerSchema,
  createVulnerabilitySchema,
  createAssetSchema,
  createRiskSchema,
  createPolicySchema,
  queryParamsSchema
} from '../src/index';
import {
  VulnerabilitySeverity,
  AssetType,
  AssetCriticality,
  PolicyCategory
} from '@secureguard/types';

describe('@secureguard/validation Zod schemas', () => {
  it('enforces email, password complexity, and 2FA length in auth schemas', () => {
    expect(loginSchema.safeParse({ email: 'bad-email', password: 'Password1!' }).success).toBe(false);
    expect(loginSchema.safeParse({ email: 'soc@secureguard.io', password: 'Password1!', twoFactorCode: '123456' }).success).toBe(true);

    expect(
      registerSchema.safeParse({
        email: 'user@secureguard.io',
        password: 'weakpassword',
        firstName: 'Ravi',
        lastName: 'Kumar',
        department: 'SOC',
        title: 'Analyst'
      }).success
    ).toBe(false);

    expect(
      registerSchema.safeParse({
        email: 'user@secureguard.io',
        password: 'StrongPassword!9',
        firstName: 'Ravi',
        lastName: 'Kumar',
        department: 'SOC',
        title: 'Analyst'
      }).success
    ).toBe(true);
  });

  it('validates CVE format, MAC address format, policy semver, and risk bounds', () => {
    expect(
      createVulnerabilitySchema.safeParse({
        cveId: 'INVALID-CVE',
        title: 'OpenSSL issue',
        description: 'Detailed vulnerability description',
        cvssScore: 9.8,
        cvssDetails: {
          vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          baseScore: 9.8,
          attackVector: 'NETWORK',
          attackComplexity: 'LOW',
          privilegesRequired: 'NONE',
          userInteraction: 'NONE',
          scope: 'UNCHANGED',
          confidentialityImpact: 'HIGH',
          integrityImpact: 'HIGH',
          availabilityImpact: 'HIGH'
        },
        severity: VulnerabilitySeverity.CRITICAL,
        affectedAssetId: 'ast-1',
        affectedAssetName: 'core-gw',
        dueDate: '2026-12-31',
        remediationSteps: 'Upgrade OpenSSL to latest patch release'
      }).success
    ).toBe(false);

    expect(
      createAssetSchema.safeParse({
        name: 'core-router-01',
        type: AssetType.ROUTER,
        operatingSystem: 'IOS-XE',
        ipAddress: '10.0.1.10',
        macAddress: '00:1A:2B:3C:4D:5E',
        location: 'US-East-DC',
        ownerDepartment: 'NetOps',
        criticality: AssetCriticality.TIER_1_MISSION_CRITICAL
      }).success
    ).toBe(true);

    expect(
      createPolicySchema.safeParse({
        title: 'Zero Trust Access Policy',
        category: PolicyCategory.ACCESS_CONTROL,
        version: 'v1',
        ownerId: 'usr-1',
        ownerName: 'CISO',
        scope: 'All enterprise endpoints',
        content: 'All administrative access requires hardware-backed MFA.',
        effectiveDate: '2026-01-01',
        reviewDate: '2027-01-01'
      }).success
    ).toBe(false);

    expect(
      createRiskSchema.safeParse({
        title: 'Unpatched edge VPN',
        category: 'Infrastructure',
        description: 'Edge concentrator missing security patch',
        likelihood: 6,
        impact: 5,
        riskOwnerId: 'usr-1',
        riskOwnerName: 'SecOps',
        mitigationStrategy: 'Apply vendor hotfix during maintenance window',
        targetDate: '2026-12-20'
      }).success
    ).toBe(false);
  });

  it('enforces integer pagination bounds and trims search query in queryParamsSchema', () => {
    const parsed = queryParamsSchema.parse({ page: '2', limit: '50', search: '  ransomware  ' });
    expect(parsed.page).toBe(2);
    expect(parsed.limit).toBe(50);
    expect(parsed.search).toBe('ransomware');

    expect(queryParamsSchema.safeParse({ limit: '10.5' }).success).toBe(false);
    expect(queryParamsSchema.safeParse({ limit: '500' }).success).toBe(false);
  });
});
