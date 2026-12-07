import { describe, it, expect } from 'vitest';
import { WebhookEngine, type WebhookEndpoint } from '../src/webhookEngine';

describe('WebhookEngine URL/subscription validation and timing-safe HMAC verification', () => {
  const engine = new WebhookEngine();

  const baseEndpoint: WebhookEndpoint = {
    id: 'wh-1',
    url: 'https://siem.example.com/hooks/secureguard',
    secret: 'super-secret-hmac-key',
    events: ['incident.created', 'alert.critical'],
    enabled: true,
    failureCount: 0
  };

  it('skips disabled endpoints, unsubscribed events, and non-HTTP URLs', async () => {
    const disabled = await engine.dispatch({ ...baseEndpoint, enabled: false }, 'incident.created', {});
    expect(disabled.delivered).toBe(false);
    expect(disabled.retryAttempt).toBe(0);

    const unsubscribed = await engine.dispatch(baseEndpoint, 'policy.updated', {});
    expect(unsubscribed.delivered).toBe(false);

    const badUrl = await engine.dispatch({ ...baseEndpoint, url: 'ftp://internal/hook' }, 'incident.created', {});
    expect(badUrl.delivered).toBe(false);
  });

  it('dispatches subscribed events and verifies sha256= HMAC signatures safely', async () => {
    const res = await engine.dispatch(baseEndpoint, 'incident.created', { incidentId: 'INC-1' });
    expect(res.delivered).toBe(true);
    expect(res.statusCode).toBe(200);
    expect(res.signature).toMatch(/^sha256=[a-f0-9]{64}$/);

    const sig = engine.generateHmacSignature('{"ok":true}', baseEndpoint.secret);
    expect(engine.verifyHmacSignature('{"ok":true}', baseEndpoint.secret, `sha256=${sig}`)).toBe(true);
    expect(engine.verifyHmacSignature('{"ok":false}', baseEndpoint.secret, `sha256=${sig}`)).toBe(false);
    expect(engine.verifyHmacSignature('{"ok":true}', baseEndpoint.secret, 'invalid-hex')).toBe(false);
  });
});
