import { describe, it, expect } from 'vitest';
import {
  checkAccountLockout,
  calculateFailedLoginResult,
  verifyAccessToken,
  verifyRefreshToken,
} from '../src/index';

describe('@secureguard/security lockout & token edge cases', () => {
  it('treats invalid or non-finite lockoutUntil timestamps as unlocked', () => {
    expect(checkAccountLockout({ lockoutUntil: 'not-a-date' } as any)).toEqual({ isLocked: false });
    expect(checkAccountLockout(null as any)).toEqual({ isLocked: false });
  });

  it('normalizes negative or NaN failed attempt counts in calculateFailedLoginResult', () => {
    const fromNeg = calculateFailedLoginResult(-5);
    expect(fromNeg.newFailedAttempts).toBe(1);
    expect(fromNeg.shouldLock).toBe(false);

    const fromNaN = calculateFailedLoginResult(Number.NaN);
    expect(fromNaN.newFailedAttempts).toBe(1);
  });

  it('rejects empty or whitespace-only tokens cleanly', () => {
    expect(() => verifyAccessToken('   ')).toThrow(/non-empty string/i);
    expect(() => verifyRefreshToken('')).toThrow(/non-empty string/i);
  });
});
