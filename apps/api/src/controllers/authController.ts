/**
 * @fileoverview SECUREGUARD Authentication Controller
 * Handles user login, registration, password lifecycle, session tokens, and 2FA.
 */

import { Request, Response } from 'express';
import { db } from '@secureguard/database';
import {
  loginSchema,
  registerSchema,
  changePasswordSchema
} from '@secureguard/validation';
import {
  hashPassword,
  verifyPassword,
  generateTokenPair,
  verifyRefreshToken,
  checkAccountLockout,
  calculateFailedLoginResult
} from '@secureguard/security';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, IUserSession, UserRole } from '@secureguard/types';
import { generateUUID } from '@secureguard/utilities';
import { AuthenticatedRequest } from '../middleware/auth';

export class AuthController {
  public static async login(req: Request, res: Response): Promise<void> {
    const parsed = loginSchema.parse(req.body);
    const ip = req.ip || '127.0.0.1';
    const userAgent = req.headers['user-agent'] || 'Unknown Client';

    const user = db.users.findOne({ email: parsed.email.toLowerCase() });
    if (!user) {
      db.loginHistory.create({
        email: parsed.email,
        ipAddress: ip,
        userAgent,
        status: 'FAILED',
        failureReason: 'Account does not exist'
      });

      res.status(401).json({
        success: false,
        error: 'Invalid email or password credentials',
        timestamp: new Date().toISOString()
      });
      return;
    }

    // Check account lockout
    const lockout = checkAccountLockout(user);
    if (lockout.isLocked) {
      db.loginHistory.create({
        userId: user.id,
        email: user.email,
        ipAddress: ip,
        userAgent,
        status: 'LOCKED_OUT',
        failureReason: `Account locked for ${lockout.remainingMinutes} more minutes`
      });

      res.status(403).json({
        success: false,
        error: `Account is temporarily locked due to excessive failed attempts. Please retry in ${lockout.remainingMinutes} minutes.`,
        timestamp: new Date().toISOString()
      });
      return;
    }

    // Verify password
    const isMatch = await verifyPassword(parsed.password, user.passwordHash);
    if (!isMatch) {
      const lockCalc = calculateFailedLoginResult(user.failedLoginAttempts || 0);
      db.users.findByIdAndUpdate(user.id, {
        failedLoginAttempts: lockCalc.newFailedAttempts,
        lockoutUntil: lockCalc.lockoutUntil,
        status: lockCalc.shouldLock ? 'Locked' : user.status
      });

      db.loginHistory.create({
        userId: user.id,
        email: user.email,
        ipAddress: ip,
        userAgent,
        status: 'FAILED',
        failureReason: 'Invalid password'
      });

      res.status(401).json({
        success: false,
        error: lockCalc.shouldLock
          ? 'Too many failed login attempts. Your account has been temporarily locked.'
          : 'Invalid email or password credentials',
        timestamp: new Date().toISOString()
      });
      return;
    }

    // Create session and issue tokens
    const sessionId = generateUUID();
    const tokenPair = generateTokenPair(user, sessionId);

    const session: IUserSession = {
      id: sessionId,
      userId: user.id,
      userEmail: user.email,
      userName: `${user.firstName} ${user.lastName}`,
      userRole: user.role,
      token: tokenPair.accessToken,
      refreshToken: tokenPair.refreshToken,
      ipAddress: ip,
      userAgent,
      deviceType: 'Desktop',
      isValid: true,
      expiresAt: new Date(Date.now() + 7 * 86400 * 1000).toISOString(),
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString()
    };

    db.sessions.create(session);

    // Reset failed login attempts and update last login
    db.users.findByIdAndUpdate(user.id, {
      failedLoginAttempts: 0,
      lockoutUntil: null,
      lastLoginAt: new Date().toISOString(),
      lastLoginIp: ip
    });

    db.loginHistory.create({
      userId: user.id,
      email: user.email,
      ipAddress: ip,
      userAgent,
      status: 'SUCCESS'
    });

    await AuditService.log({
      userId: user.id,
      userName: `${user.firstName} ${user.lastName}`,
      userRole: user.role,
      action: AuditAction.USER_LOGIN,
      module: 'AUTH',
      ipAddress: ip,
      userAgent,
      description: `User authenticated successfully with role [${user.role}]`
    });

    // Strip sensitive hash
    const { passwordHash, twoFactorSecret, ...userSafe } = user;

    res.status(200).json({
      success: true,
      message: 'Login successful',
      data: {
        user: userSafe,
        tokens: tokenPair,
        session
      },
      timestamp: new Date().toISOString()
    });
  }

  public static async register(req: Request, res: Response): Promise<void> {
    const parsed = registerSchema.parse(req.body);
    const existing = db.users.findOne({ email: parsed.email.toLowerCase() });

    if (existing) {
      res.status(409).json({
        success: false,
        error: 'An account with this email address already exists',
        timestamp: new Date().toISOString()
      });
      return;
    }

    const hashedPassword = await hashPassword(parsed.password);
    const userId = generateUUID();

    const newUser = db.users.create({
      id: userId,
      email: parsed.email.toLowerCase(),
      passwordHash: hashedPassword,
      firstName: parsed.firstName,
      lastName: parsed.lastName,
      role: UserRole.VIEWER,
      department: parsed.department,
      title: parsed.title,
      phone: parsed.phone,
      status: 'Active',
      twoFactorEnabled: false,
      failedLoginAttempts: 0,
      lockoutUntil: null,
      passwordChangedAt: new Date().toISOString()
    });

    const sessionId = generateUUID();
    const tokenPair = generateTokenPair(newUser, sessionId);
    const ip = req.ip || '127.0.0.1';
    const userAgent = req.headers['user-agent'] || 'Unknown Client';

    db.sessions.create({
      id: sessionId,
      userId: newUser.id,
      userEmail: newUser.email,
      userName: `${newUser.firstName} ${newUser.lastName}`,
      userRole: newUser.role,
      token: tokenPair.accessToken,
      refreshToken: tokenPair.refreshToken,
      ipAddress: ip,
      userAgent,
      deviceType: 'Desktop',
      isValid: true,
      expiresAt: new Date(Date.now() + 7 * 86400 * 1000).toISOString(),
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString()
    });

    await AuditService.log({
      userId: newUser.id,
      userName: `${newUser.firstName} ${newUser.lastName}`,
      userRole: newUser.role,
      action: AuditAction.USER_CREATE,
      module: 'AUTH',
      description: `New user self-registered account with role [${newUser.role}]`
    });

    const { passwordHash, twoFactorSecret, ...userSafe } = newUser;

    res.status(201).json({
      success: true,
      message: 'User registered successfully',
      data: {
        user: userSafe,
        tokens: tokenPair
      },
      timestamp: new Date().toISOString()
    });
  }

  public static async refreshToken(req: Request, res: Response): Promise<void> {
    const refreshToken = req.body?.refreshToken;
    if (typeof refreshToken !== 'string' || !refreshToken.trim()) {
      res.status(400).json({
        success: false,
        error: 'Refresh token is required',
        timestamp: new Date().toISOString()
      });
      return;
    }

    try {
      const decoded = verifyRefreshToken(refreshToken);
      const user = db.users.findById(decoded.userId);
      const session = db.sessions.findById(decoded.sessionId);

      if (!user || !session || !session.isValid) {
        res.status(401).json({
          success: false,
          error: 'Invalid or revoked session',
          timestamp: new Date().toISOString()
        });
        return;
      }

      const tokenPair = generateTokenPair(user, session.id);
      db.sessions.findByIdAndUpdate(session.id, {
        token: tokenPair.accessToken,
        lastActiveAt: new Date().toISOString()
      });

      res.status(200).json({
        success: true,
        data: { tokens: tokenPair },
        timestamp: new Date().toISOString()
      });
    } catch (err: any) {
      res.status(401).json({
        success: false,
        error: err.message,
        timestamp: new Date().toISOString()
      });
    }
  }

  public static async logout(req: AuthenticatedRequest, res: Response): Promise<void> {
    if (req.user?.sessionId) {
      db.sessions.findByIdAndUpdate(req.user.sessionId, { isValid: false });
    }

    if (req.user) {
      await AuditService.log({
        userId: req.user.userId,
        userName: req.user.email,
        userRole: req.user.role,
        action: AuditAction.USER_LOGOUT,
        module: 'AUTH',
        description: 'User logged out and invalidated session'
      });
    }

    res.status(200).json({
      success: true,
      message: 'Logged out successfully',
      timestamp: new Date().toISOString()
    });
  }

  public static async getProfile(req: AuthenticatedRequest, res: Response): Promise<void> {
    const user = db.users.findById(req.user!.userId);
    if (!user) {
      res.status(404).json({ success: false, error: 'User not found' });
      return;
    }

    const { passwordHash, twoFactorSecret, ...userSafe } = user;
    res.status(200).json({
      success: true,
      data: userSafe,
      timestamp: new Date().toISOString()
    });
  }

  public static async changePassword(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = changePasswordSchema.parse(req.body);
    const user = db.users.findById(req.user!.userId);
    if (!user) {
      res.status(404).json({ success: false, error: 'User not found' });
      return;
    }

    const isCurrentValid = await verifyPassword(parsed.currentPassword, user.passwordHash);
    if (!isCurrentValid) {
      res.status(400).json({
        success: false,
        error: 'Current password does not match records',
        timestamp: new Date().toISOString()
      });
      return;
    }

    const newHash = await hashPassword(parsed.newPassword);
    db.users.findByIdAndUpdate(user.id, {
      passwordHash: newHash,
      passwordChangedAt: new Date().toISOString()
    });

    // Revoke all active sessions so existing tokens cannot survive password rotation
    const activeSessions = db.sessions.find({ userId: user.id, isValid: true });
    for (const session of activeSessions) {
      db.sessions.findByIdAndUpdate(session.id, { isValid: false });
    }

    await AuditService.log({
      userId: user.id,
      userName: `${user.firstName} ${user.lastName}`,
      userRole: user.role,
      action: AuditAction.USER_UPDATE,
      module: 'AUTH',
      description: 'User updated their account password'
    });

    res.status(200).json({
      success: true,
      message: 'Password changed successfully',
      timestamp: new Date().toISOString()
    });
  }
}

