/**
 * @fileoverview SECUREGUARD Enterprise Security Subsystem
 * Cryptographic hashing, JWT issuance and verification, RBAC evaluation,
 * account lockout protection, and data sanitization.
 */

import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { UserRole, type IUser, type IAuthTokenPayload } from '@secureguard/types';
import { SYSTEM_CONFIG, ROLE_PERMISSIONS, type PermissionCode } from '@secureguard/config';

// ============================================================================
// 1. PASSWORD HASHING & VERIFICATION (Bcrypt)
// ============================================================================

export async function hashPassword(plainText: string): Promise<string> {
  const salt = await bcrypt.genSalt(SYSTEM_CONFIG.SECURITY.PASSWORD_SALT_ROUNDS);
  return bcrypt.hash(plainText, salt);
}

export async function verifyPassword(plainText: string, hashed: string): Promise<boolean> {
  if (!plainText || !hashed) return false;
  return bcrypt.compare(plainText, hashed);
}

// ============================================================================
// 2. JWT TOKEN MANAGEMENT
// ============================================================================

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  expiresIn: string;
}

export function generateTokenPair(user: IUser, sessionId: string): TokenPair {
  const permissions = ROLE_PERMISSIONS[user.role] || [];

  const payload: IAuthTokenPayload = {
    userId: user.id,
    email: user.email,
    role: user.role,
    permissions,
    sessionId
  };

  const accessToken = jwt.sign(payload, SYSTEM_CONFIG.JWT.ACCESS_SECRET, {
    expiresIn: SYSTEM_CONFIG.JWT.ACCESS_EXPIRY as any
  });

  const refreshToken = jwt.sign(
    { userId: user.id, sessionId, type: 'REFRESH' },
    SYSTEM_CONFIG.JWT.REFRESH_SECRET,
    { expiresIn: SYSTEM_CONFIG.JWT.REFRESH_EXPIRY as any }
  );

  return {
    accessToken,
    refreshToken,
    expiresIn: SYSTEM_CONFIG.JWT.ACCESS_EXPIRY
  };
}

export function verifyAccessToken(token: string): IAuthTokenPayload {
  if (!token || typeof token !== 'string' || !token.trim()) {
    throw new Error('Access token must be a non-empty string');
  }
  try {
    return jwt.verify(token.trim(), SYSTEM_CONFIG.JWT.ACCESS_SECRET) as IAuthTokenPayload;
  } catch (err: any) {
    throw new Error(`Invalid or expired access token: ${err.message}`);
  }
}

export function verifyRefreshToken(token: string): { userId: string; sessionId: string } {
  if (!token || typeof token !== 'string' || !token.trim()) {
    throw new Error('Refresh token must be a non-empty string');
  }
  try {
    const decoded = jwt.verify(token.trim(), SYSTEM_CONFIG.JWT.REFRESH_SECRET) as any;
    if (decoded.type !== 'REFRESH') {
      throw new Error('Not a refresh token');
    }
    return { userId: decoded.userId, sessionId: decoded.sessionId };
  } catch (err: any) {
    throw new Error(`Invalid or expired refresh token: ${err.message}`);
  }
}

// ============================================================================
// 3. RBAC (ROLE-BASED ACCESS CONTROL) ENGINE
// ============================================================================

export function hasPermission(userRole: UserRole, requiredPermission: PermissionCode): boolean {
  if (userRole === UserRole.SUPER_ADMIN) return true;
  const rolePermissions = ROLE_PERMISSIONS[userRole];
  if (!rolePermissions) return false;
  return rolePermissions.includes(requiredPermission);
}

export function hasAnyPermission(userRole: UserRole, permissions: PermissionCode[]): boolean {
  if (userRole === UserRole.SUPER_ADMIN) return true;
  return permissions.some(p => hasPermission(userRole, p));
}

export function hasAllPermissions(userRole: UserRole, permissions: PermissionCode[]): boolean {
  if (userRole === UserRole.SUPER_ADMIN) return true;
  return permissions.every(p => hasPermission(userRole, p));
}

// ============================================================================
// 4. ACCOUNT LOCKOUT POLICY ENFORCEMENT
// ============================================================================

export interface LockoutStatus {
  isLocked: boolean;
  remainingMinutes?: number;
  lockoutUntil?: string | null;
}

export function checkAccountLockout(user: IUser): LockoutStatus {
  if (!user || !user.lockoutUntil) {
    return { isLocked: false };
  }

  const lockoutExpiry = new Date(user.lockoutUntil).getTime();
  if (!Number.isFinite(lockoutExpiry)) {
    return { isLocked: false };
  }
  const now = Date.now();

  if (now < lockoutExpiry) {
    const remainingMinutes = Math.ceil((lockoutExpiry - now) / (60 * 1000));
    return {
      isLocked: true,
      remainingMinutes,
      lockoutUntil: user.lockoutUntil
    };
  }

  return { isLocked: false };
}

export function calculateFailedLoginResult(currentFailedAttempts: number): {
  newFailedAttempts: number;
  lockoutUntil: string | null;
  shouldLock: boolean;
} {
  const safeCurrent = Number.isFinite(currentFailedAttempts) && currentFailedAttempts > 0
    ? Math.floor(currentFailedAttempts)
    : 0;
  const newFailedAttempts = safeCurrent + 1;
  if (newFailedAttempts >= SYSTEM_CONFIG.SECURITY.MAX_FAILED_LOGINS) {
    const lockoutDate = new Date(Date.now() + SYSTEM_CONFIG.SECURITY.LOCKOUT_DURATION_MINUTES * 60 * 1000);
    return {
      newFailedAttempts,
      lockoutUntil: lockoutDate.toISOString(),
      shouldLock: true
    };
  }
  return {
    newFailedAttempts,
    lockoutUntil: null,
    shouldLock: false
  };
}

// ============================================================================
// 5. INPUT SANITIZATION
// ============================================================================

export function sanitizeString(input: string): string {
  if (typeof input !== 'string') return input;
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
    .replace(/\//g, '&#x2F;');
}

export function sanitizeObject<T extends Record<string, any>>(obj: T): T {
  if (!obj || typeof obj !== 'object') return obj;
  const result: any = Array.isArray(obj) ? [] : {};
  for (const [key, value] of Object.entries(obj)) {
    if (typeof value === 'string') {
      result[key] = sanitizeString(value);
    } else if (typeof value === 'object' && value !== null) {
      result[key] = sanitizeObject(value);
    } else {
      result[key] = value;
    }
  }
  return result;
}
