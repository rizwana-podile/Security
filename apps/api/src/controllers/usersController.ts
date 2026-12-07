/**
 * @fileoverview SECUREGUARD User Administration Controller
 * User directory, RBAC role assignment, account activation, and lockout management.
 */

import { Response } from 'express';
import { z } from 'zod';
import { db } from '@secureguard/database';
import { queryParamsSchema } from '@secureguard/validation';
import { hashPassword } from '@secureguard/security';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, IUser, UserRole, UserStatus } from '@secureguard/types';
import { generateUUID, paginateArray } from '@secureguard/utilities';
import { AuthenticatedRequest } from '../middleware/auth';

const createUserPayloadSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
  firstName: z.string().min(1, 'First name is required'),
  lastName: z.string().min(1, 'Last name is required'),
  role: z.nativeEnum(UserRole).optional(),
  department: z.string().min(1).optional(),
  title: z.string().min(1).optional(),
  phone: z.string().optional()
});

const updateUserPayloadSchema = z.object({
  firstName: z.string().min(1).optional(),
  lastName: z.string().min(1).optional(),
  role: z.nativeEnum(UserRole).optional(),
  department: z.string().min(1).optional(),
  title: z.string().min(1).optional(),
  phone: z.string().optional(),
  status: z.nativeEnum(UserStatus).optional(),
  password: z.string().min(8, 'Password must be at least 8 characters').optional()
});

function sanitizeUser<T extends Record<string, any>>(user: T): Omit<T, 'passwordHash' | 'twoFactorSecret'> {
  const { passwordHash, twoFactorSecret, ...safe } = user;
  return safe;
}

export class UsersController {
  public static async getUsers(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.users.all();

    const { role, status, department } = req.query;
    if (role && role !== 'ALL') items = items.filter(u => u.role === role);
    if (status && status !== 'ALL') items = items.filter(u => u.status === status);
    if (department && department !== 'ALL') items = items.filter(u => u.department === department);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(u =>
        u.email.toLowerCase().includes(q) ||
        u.firstName.toLowerCase().includes(q) ||
        u.lastName.toLowerCase().includes(q) ||
        u.department.toLowerCase().includes(q) ||
        u.title.toLowerCase().includes(q)
      );
    }

    // Sort
    const sortField = params.sortBy || 'createdAt';
    const isAsc = params.sortOrder === 'asc';
    items.sort((a, b) => {
      const valA = (a as any)[sortField] || '';
      const valB = (b as any)[sortField] || '';
      if (valA < valB) return isAsc ? -1 : 1;
      if (valA > valB) return isAsc ? 1 : -1;
      return 0;
    });

    // Sanitize passwords from output
    const sanitized = items.map(({ passwordHash, twoFactorSecret, ...safe }) => safe);
    const paginated = paginateArray(sanitized, params.page, params.limit);

    res.status(200).json({ success: true, data: paginated, timestamp: new Date().toISOString() });
  }

  public static async getUserById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const user = db.users.findById(String(req.params.id));
    if (!user) {
      res.status(404).json({ success: false, error: 'User not found' });
      return;
    }

    const { passwordHash, twoFactorSecret, ...safe } = user;
    res.status(200).json({ success: true, data: safe, timestamp: new Date().toISOString() });
  }

  public static async createUser(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createUserPayloadSchema.parse(req.body);
    const normalizedEmail = parsed.email.toLowerCase();

    const existing = db.users.findOne({ email: normalizedEmail });
    if (existing) {
      res.status(409).json({ success: false, error: 'User with this email already exists' });
      return;
    }

    const hashedPassword = await hashPassword(parsed.password);

    const newUser: IUser = {
      id: generateUUID(),
      email: normalizedEmail,
      passwordHash: hashedPassword,
      firstName: parsed.firstName,
      lastName: parsed.lastName,
      role: parsed.role || UserRole.VIEWER,
      department: parsed.department || 'General Operations',
      title: parsed.title || 'Security Specialist',
      phone: parsed.phone || '',
      status: UserStatus.ACTIVE,
      twoFactorEnabled: false,
      failedLoginAttempts: 0,
      lockoutUntil: null,
      passwordChangedAt: new Date().toISOString(),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.users.create(newUser);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.USER_CREATE,
      module: 'USERS',
      targetId: newUser.id,
      description: `Created user account [${newUser.email}] with role [${newUser.role}]`
    });

    res.status(201).json({ success: true, data: sanitizeUser(newUser), message: 'User created successfully' });
  }

  public static async updateUser(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.users.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'User not found' });
      return;
    }

    const parsed = updateUserPayloadSchema.parse(req.body);
    const { password, ...safeFields } = parsed;
    const updates: Record<string, any> = { ...safeFields };
    if (password) {
      updates.passwordHash = await hashPassword(password);
      updates.passwordChangedAt = new Date().toISOString();
    }

    const updated = db.users.findByIdAndUpdate(String(req.params.id), updates);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.USER_UPDATE,
      module: 'USERS',
      targetId: existing.id,
      description: `Updated profile details for [${existing.email}]`
    });

    res.status(200).json({ success: true, data: sanitizeUser(updated!), message: 'User updated successfully' });
  }

  public static async deleteUser(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.users.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'User not found' });
      return;
    }

    db.users.findByIdAndDelete(String(req.params.id));

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.USER_DELETE,
      module: 'USERS',
      targetId: String(req.params.id),
      description: `Deleted user account [${existing.email}]`
    });

    res.status(200).json({ success: true, message: 'User deleted successfully' });
  }

  public static async toggleLock(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.users.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'User not found' });
      return;
    }

    const isCurrentlyLocked = existing.status === UserStatus.LOCKED || !!existing.lockoutUntil;
    const newStatus = isCurrentlyLocked ? UserStatus.ACTIVE : UserStatus.LOCKED;
    const lockoutUntil = isCurrentlyLocked ? null : new Date(Date.now() + 60 * 60 * 1000).toISOString();

    const updated = db.users.findByIdAndUpdate(String(req.params.id), {
      status: newStatus,
      lockoutUntil,
      failedLoginAttempts: 0
    });

    if (newStatus === UserStatus.LOCKED) {
      const activeSessions = db.sessions.find({ userId: existing.id, isValid: true });
      for (const session of activeSessions) {
        db.sessions.findByIdAndUpdate(session.id, { isValid: false });
      }
    }

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: isCurrentlyLocked ? 'USER_UNLOCK' : 'USER_LOCK',
      module: 'USERS',
      targetId: existing.id,
      description: `${isCurrentlyLocked ? 'Unlocked' : 'Locked'} account [${existing.email}]`
    });

    res.status(200).json({ success: true, data: sanitizeUser(updated!), message: `Account ${newStatus.toLowerCase()}` });
  }
}

