import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ThreatsController } from '../src/controllers/threatsController';
import { db } from '@secureguard/database';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('ThreatsController guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('safely falls back to threatScore when given an unknown sortBy key', async () => {
    vi.spyOn(db.threats, 'all').mockReturnValue([
      { id: '1', threatScore: 20, threatCode: 'T1', name: 'Low', description: 'd', mitigationStrategy: 'm' },
      { id: '2', threatScore: 95, threatCode: 'T2', name: 'High', description: 'd', mitigationStrategy: 'm' }
    ] as any);
    const res = makeRes();
    await ThreatsController.getThreats({ query: { sortBy: 'constructor', sortOrder: 'desc' } } as any, res);
    expect(res.statusCode).toBe(200);
    expect(res.body.data.items[0].threatScore).toBe(95);
  });
});
