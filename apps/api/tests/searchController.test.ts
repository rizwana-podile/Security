import { describe, it, expect, vi, beforeEach } from 'vitest';
import { SearchController } from '../src/controllers/searchController';
import { db } from '@secureguard/database';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('SearchController safety guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('handles sparse records with missing fields without throwing', async () => {
    vi.spyOn(db.incidents, 'all').mockReturnValue([{ id: '1', title: 'Ransomware alert' }] as any);
    vi.spyOn(db.threats, 'all').mockReturnValue([{ id: '2' }] as any);
    vi.spyOn(db.vulnerabilities, 'all').mockReturnValue([{ id: '3' }] as any);
    vi.spyOn(db.assets, 'all').mockReturnValue([{ id: '4' }] as any);
    vi.spyOn(db.alerts, 'all').mockReturnValue([{ id: '5' }] as any);
    vi.spyOn(db.users, 'all').mockReturnValue([{ id: '6' }] as any);

    const res = makeRes();
    await SearchController.search({ query: { q: 'ransom' } } as any, res);
    expect(res.statusCode).toBe(200);
    expect(res.body.data.totalMatches).toBe(1);
  });

  it('ignores non-string query values safely', async () => {
    const res = makeRes();
    await SearchController.search({ query: { q: ['a', 'b'] } } as any, res);
    expect(res.statusCode).toBe(200);
    expect(res.body.data.totalMatches).toBe(0);
  });
});
