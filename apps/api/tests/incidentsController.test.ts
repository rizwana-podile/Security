import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IncidentsController } from '../src/controllers/incidentsController';
import { db } from '@secureguard/database';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('IncidentsController guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('guards non-array comments when adding a comment', async () => {
    vi.spyOn(db.incidents, 'findById').mockReturnValue({ id: 'i1', comments: undefined } as any);
    let captured: any;
    vi.spyOn(db.incidents, 'findByIdAndUpdate').mockImplementation((_id, u: any) => { captured = u; return { id: 'i1', ...u } as any; });
    const res = makeRes();
    await IncidentsController.addComment({
      params: { id: 'i1' },
      body: { comment: 'Containment initiated' },
      user: { userId: 'u1', email: 'soc@corp.io', role: 'ANALYST' }
    } as any, res);
    expect(res.statusCode).toBe(201);
    expect(captured.comments.length).toBe(1);
    expect(captured.comments[0].comment).toBe('Containment initiated');
  });
});
