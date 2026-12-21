import { describe, it, expect, vi, beforeEach } from 'vitest';
import { VulnerabilitiesController } from '../src/controllers/vulnerabilitiesController';
import { db } from '@secureguard/database';
import { AuditService } from '@secureguard/audit-service';
import { socketServer } from '../src/sockets';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('VulnerabilitiesController guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('rejects NaN or reversed CVSS bounds with 400', async () => {
    vi.spyOn(db.vulnerabilities, 'all').mockReturnValue([] as any);
    const r1 = makeRes();
    await VulnerabilitiesController.getVulnerabilities({ query: { minCvss: 'bad' } } as any, r1);
    expect(r1.statusCode).toBe(400);

    const r2 = makeRes();
    await VulnerabilitiesController.getVulnerabilities({ query: { minCvss: '8', maxCvss: '4' } } as any, r2);
    expect(r2.statusCode).toBe(400);
  });

  it('decrements asset openVulnerabilitiesCount on delete without going below 0', async () => {
    vi.spyOn(db.vulnerabilities, 'findById').mockReturnValue({ id: 'v1', cveId: 'CVE-2026-0001', affectedAssetId: 'a1' } as any);
    vi.spyOn(db.vulnerabilities, 'findByIdAndDelete').mockReturnValue(true as any);
    vi.spyOn(db.assets, 'findById').mockReturnValue({ id: 'a1', openVulnerabilitiesCount: 1 } as any);
    const assetUpdate = vi.spyOn(db.assets, 'findByIdAndUpdate').mockReturnValue({} as any);
    vi.spyOn(AuditService, 'log').mockResolvedValue(undefined as any);
    vi.spyOn(socketServer, 'broadcast').mockImplementation(() => {});

    const res = makeRes();
    await VulnerabilitiesController.deleteVulnerability({ params: { id: 'v1' }, user: { userId: 'u1', email: 'a@b.com', role: 'ADMIN' } } as any, res);
    expect(res.statusCode).toBe(200);
    expect(assetUpdate).toHaveBeenCalledWith('a1', { openVulnerabilitiesCount: 0 });
  });
});
