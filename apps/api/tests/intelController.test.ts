import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IntelController } from '../src/controllers/intelController';
import { db } from '@secureguard/database';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('IntelController validation guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('returns 400 for non-numeric or out-of-range minScore instead of empty list', async () => {
    vi.spyOn(db.threatIndicators, 'all').mockReturnValue([] as any);
    const r1 = makeRes();
    await IntelController.getIndicators({ query: { minScore: 'abc' } } as any, r1);
    expect(r1.statusCode).toBe(400);

    const r2 = makeRes();
    await IntelController.getIndicators({ query: { minScore: '150' } } as any, r2);
    expect(r2.statusCode).toBe(400);
  });
});
