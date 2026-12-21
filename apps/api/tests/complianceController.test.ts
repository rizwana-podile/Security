import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ComplianceController } from '../src/controllers/complianceController';
import { db } from '@secureguard/database';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('ComplianceController evidence sanitization', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('strips path traversal sequences from fileName and guards missing evidenceItems', async () => {
    vi.spyOn(db.complianceControls, 'findById').mockReturnValue({ id: 'c1', evidenceItems: undefined } as any);
    let captured: any;
    vi.spyOn(db.complianceControls, 'findByIdAndUpdate').mockImplementation((_id, update: any) => {
      captured = update;
      return { id: 'c1', ...update } as any;
    });

    const res = makeRes();
    await ComplianceController.uploadEvidence({
      params: { id: 'c1' },
      body: { title: ' SOC2 Report ', fileName: '../../etc/passwd' },
      user: { email: 'auditor@corp.io' }
    } as any, res);

    expect(res.statusCode).toBe(201);
    expect(captured.evidenceItems[0].title).toBe('SOC2 Report');
    expect(captured.evidenceItems[0].fileName).toBe('passwd');
    expect(captured.evidenceItems[0].fileName).not.toContain('..');
  });
});
