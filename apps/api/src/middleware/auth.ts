/**
 * @fileoverview SECUREGUARD Authentication & RBAC Middleware
 * Enforces JWT token verification and role/permission authorization on API routes.
 */

import { Request, Response, NextFunction } from 'express';
import { IAuthTokenPayload, UserRole } from '@secureguard/types';
import { PermissionCode } from '@secureguard/config';
import { verifyAccessToken, hasPermission } from '@secureguard/security';

export interface AuthenticatedRequest extends Request {
  user?: IAuthTokenPayload;
}

export function authenticate(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  const match = typeof authHeader === 'string' ? /^Bearer\s+(.+)$/i.exec(authHeader.trim()) : null;
  const token = match?.[1]?.trim();

  if (!token) {
    res.status(401).json({
      success: false,
      error: 'Unauthorized: Authentication token is missing or malformed',
      timestamp: new Date().toISOString()
    });
    return;
  }

  try {
    const payload = verifyAccessToken(token);
    req.user = payload;
    next();
  } catch (err: any) {
    res.status(401).json({
      success: false,
      error: `Unauthorized: ${err.message}`,
      timestamp: new Date().toISOString()
    });
  }
}

export function requirePermission(permission: PermissionCode) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({
        success: false,
        error: 'Unauthorized: User not authenticated',
        timestamp: new Date().toISOString()
      });
      return;
    }

    if (!hasPermission(req.user.role, permission)) {
      res.status(403).json({
        success: false,
        error: `Forbidden: User role [${req.user.role}] does not possess required permission [${permission}]`,
        timestamp: new Date().toISOString()
      });
      return;
    }

    next();
  };
}

export function requireRole(...allowedRoles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({
        success: false,
        error: 'Unauthorized: User not authenticated',
        timestamp: new Date().toISOString()
      });
      return;
    }

    if (req.user.role === UserRole.SUPER_ADMIN) {
      next();
      return;
    }

    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({
        success: false,
        error: `Forbidden: Requires one of [${allowedRoles.join(', ')}]`,
        timestamp: new Date().toISOString()
      });
      return;
    }

    next();
  };
}
