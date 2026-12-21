import { describe, it, expect, vi, beforeEach } from 'vitest';
import { AlertsController } from '../src/controllers/alertsController';
import { db } from '@secureguard/database';
import { AlertStatus } from '@secureguard/types';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('AlertsController lifecycle guards', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('rejects duplicate escalation of an already-escalated alert with 409', async () => {
    vi.spyOn(db.alerts, 'findById').mockReturnValue({ id: 'a1', status: AlertStatus.ESCALATED } as any);
    const res = makeRes();
    await AlertsController.escalateAlert({ params: { id: 'a1' }, user: { userId: 'u1', email: 'a@b.com', role: 'ADMIN' } } as any, res);
    expect(res.statusCode).toBe(409);
  });

  it('rejects escalating or re-resolving a resolved alert with 409', async () => {
    vi.spyOn(db.alerts, 'findById').mockReturnValue({ id: 'a2', status: AlertStatus.RESOLVED } as any);
    const r1 = makeRes();
    await AlertsController.escalateAlert({ params: { id: 'a2' }, user: { userId: 'u1', email: 'a@b.com', role: 'ADMIN' } } as any, r1);
    expect(r1.statusCode).toBe(409);

    const r2 = makeRes();
    await AlertsController.resolveAlert({ params: { id: 'a2' } } as any, r2);
    expect(r2.statusCode).toBe(409);
  });
});
