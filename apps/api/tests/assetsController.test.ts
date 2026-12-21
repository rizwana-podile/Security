import { describe, it, expect, vi, beforeEach } from 'vitest';
import { AssetsController } from '../src/controllers/assetsController';
import { db } from '@secureguard/database';
import { AuditService } from '@secureguard/audit-service';
import { socketServer } from '../src/sockets';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('AssetsController guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('preserves securityScore of 0 instead of defaulting to 85', async () => {
    vi.spyOn(db.assets, 'countDocuments').mockReturnValue(0);
    vi.spyOn(db.assets, 'create').mockImplementation((doc: any) => doc);
    vi.spyOn(AuditService, 'log').mockResolvedValue(undefined as any);
    vi.spyOn(socketServer, 'broadcast').mockImplementation(() => {});

    const res = makeRes();
    await AssetsController.createAsset({
      body: {
        name: 'Exposed Host',
        type: 'Server',
        operatingSystem: 'Linux',
        osVersion: '22.04',
        ipAddress: '10.0.0.5',
        macAddress: '00:11:22:33:44:55',
        location: 'DC-1',
        ownerDepartment: 'Infra',
        criticality: 'Tier 1 - Mission Critical',
        securityScore: 0
      },
      user: { userId: 'u1', email: 'sec@corp.io', role: 'ADMIN' }
    } as any, res);

    expect(res.statusCode).toBe(201);
    expect(res.body.data.securityScore).toBe(0);
  });

  it('ignores non-allowlisted sortBy keys safely', async () => {
    vi.spyOn(db.assets, 'all').mockReturnValue([
      { id: '1', securityScore: 40, assetTag: 'A1', name: 'B', ipAddress: '1.1.1.1', location: 'x', ownerDepartment: 'd' },
      { id: '2', securityScore: 90, assetTag: 'A2', name: 'A', ipAddress: '1.1.1.2', location: 'x', ownerDepartment: 'd' }
    ] as any);
    const res = makeRes();
    await AssetsController.getAssets({ query: { sortBy: '__proto__', sortOrder: 'desc' } } as any, res);
    expect(res.statusCode).toBe(200);
    expect(res.body.data.items[0].securityScore).toBe(90);
  });
});
