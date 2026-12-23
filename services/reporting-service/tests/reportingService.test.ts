import { describe, it, expect, vi, afterEach } from 'vitest';
import { ReportingService } from '../src/index';
import { ReportFormat, ReportType } from '@secureguard/types';
import { db } from '@secureguard/database';

describe('ReportingService date validation & real metric calculations', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('rejects empty title or inverted date range', async () => {
    await expect(
      ReportingService.generateReport({
        title: '   ',
        type: ReportType.VULNERABILITY_ASSESSMENT,
        format: ReportFormat.JSON,
        generatedById: 'u1',
        generatedByName: 'Admin',
        dateRangeStart: '2026-12-01',
        dateRangeEnd: '2026-12-07',
      })
    ).rejects.toThrow(/title/i);

    await expect(
      ReportingService.generateReport({
        title: 'Q4 Audit',
        type: ReportType.VULNERABILITY_ASSESSMENT,
        format: ReportFormat.JSON,
        generatedById: 'u1',
        generatedByName: 'Admin',
        dateRangeStart: '2026-12-10',
        dateRangeEnd: '2026-12-01',
      })
    ).rejects.toThrow(/date range/i);
  });

  it('computes real vulnerability remediation and compliance readiness percentages instead of hardcoded numbers', async () => {
    vi.spyOn(db.vulnerabilities, 'all').mockReturnValue([
      { cvssScore: 9.5, status: 'Patched' },
      { cvssScore: 7.5, status: 'Open' },
    ] as any);
    vi.spyOn(db.complianceControls, 'all').mockReturnValue([
      { status: 'Compliant' },
      { status: 'Compliant' },
      { status: 'Non-Compliant' },
      { status: 'Non-Compliant' },
    ] as any);
    vi.spyOn(db.reports, 'create').mockImplementation((r: any) => r);

    const vulnReport = await ReportingService.generateReport({
      title: 'Vuln Posture',
      type: ReportType.VULNERABILITY_ASSESSMENT,
      format: ReportFormat.JSON,
      generatedById: 'u1',
      generatedByName: 'Admin',
      dateRangeStart: '2026-12-01',
      dateRangeEnd: '2026-12-07',
    });
    expect(vulnReport.summaryData).toBeDefined();
    expect(vulnReport.summaryData?.remediationProgressPercent).toBe(50);

    const compReport = await ReportingService.generateReport({
      title: 'Compliance',
      type: ReportType.COMPLIANCE_AUDIT_READINESS,
      format: ReportFormat.JSON,
      generatedById: 'u1',
      generatedByName: 'Admin',
      dateRangeStart: '2026-12-01',
      dateRangeEnd: '2026-12-07',
    });
    expect(compReport.summaryData).toBeDefined();
    expect(compReport.summaryData?.auditReadinessScore).toBe(50);
  });
});
