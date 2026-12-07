import { describe, it, expect } from 'vitest';
import { LoggerService, resolveLogLevel, redactMetadata } from '../src/index';

describe('@secureguard/logger level validation, recent limit bounds, and metadata redaction', () => {
  it('normalizes LOG_LEVEL case-insensitively and falls back to info on invalid values', () => {
    expect(resolveLogLevel('WARN')).toBe('warn');
    expect(resolveLogLevel('debug')).toBe('debug');
    expect(resolveLogLevel('VERBOSE')).toBe('info');
    expect(resolveLogLevel(undefined)).toBe('info');
  });

  it('returns empty array for getRecentLogs when limit <= 0 or NaN', () => {
    const svc = new LoggerService('info');
    const child = svc.createChild('TestMod');
    child.info('Message 1');
    child.warn('Message 2');

    expect(svc.getRecentLogs(0)).toEqual([]);
    expect(svc.getRecentLogs(-5)).toEqual([]);
    expect(svc.getRecentLogs(NaN)).toEqual([]);
    expect(svc.getRecentLogs(1).length).toBe(1);
  });

  it('recursively redacts sensitive keys in metadata before emitting', () => {
    const svc = new LoggerService('debug');
    const captured: any[] = [];
    const unsubscribe = svc.subscribe((entry) => captured.push(entry));

    const child = svc.createChild('AuthTest');
    child.info('User event', {
      email: 'soc@secureguard.io',
      password: 'plain-password',
      nested: {
        refreshToken: 'secret-jwt',
        safeTag: 'ok'
      }
    });
    unsubscribe();

    expect(captured.length).toBe(1);
    expect(captured[0].metadata).toEqual({
      email: 'soc@secureguard.io',
      password: '[REDACTED]',
      nested: {
        refreshToken: '[REDACTED]',
        safeTag: 'ok'
      }
    });

    const circular: any = { token: 'abc' };
    circular.self = circular;
    expect(redactMetadata(circular)).toEqual({ token: '[REDACTED]', self: '[Circular]' });
  });
});
