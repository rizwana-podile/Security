import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventsController } from '../src/controllers/eventsController';
import { db } from '@secureguard/database';
import { socketServer } from '../src/sockets';

function makeRes() {
  const res: any = { statusCode: 200, body: null };
  res.status = (c: number) => { res.statusCode = c; return res; };
  res.json = (d: any) => { res.body = d; return res; };
  return res;
}

describe('EventsController validation', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('rejects out-of-range ports and invalid severity', async () => {
    const r1 = makeRes();
    await EventsController.ingestEvent({ body: { destinationPort: 70000 } } as any, r1);
    expect(r1.statusCode).toBe(400);

    const r2 = makeRes();
    await EventsController.ingestEvent({ body: { severity: 'EXTREME' } } as any, r2);
    expect(r2.statusCode).toBe(400);
  });

  it('accepts valid event with port 0 preserved and generates EVT-ING id', async () => {
    vi.spyOn(db.securityEvents, 'create').mockImplementation((e: any) => e);
    vi.spyOn(socketServer, 'broadcast').mockImplementation(() => {});
    const res = makeRes();
    await EventsController.ingestEvent({ body: { protocol: 'icmp', sourcePort: 0, destinationPort: 0 } } as any, res);
    expect(res.statusCode).toBe(201);
    expect(res.body.data.protocol).toBe('ICMP');
    expect(res.body.data.sourcePort).toBe(0);
    expect(res.body.data.eventId).toMatch(/^EVT-ING-\d{6}$/);
  });
});
