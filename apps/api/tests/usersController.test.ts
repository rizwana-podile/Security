import { describe, it, expect, beforeEach } from 'vitest';
import { ZodError } from 'zod';
import { UsersController } from '../src/controllers/usersController';
import { db } from '@secureguard/database';
import { UserRole, UserStatus } from '@secureguard/types';

function createRes() {
  const res: any = { statusCode: 200, payload: null };
  res.status = (code: number) => {
    res.statusCode = code;
    return res;
  };
  res.json = (body: any) => {
    res.payload = body;
    return res;
  };
  return res;
}

describe('UsersController validation, field whitelisting, and session revocation', () => {
  const adminUser = { userId: 'admin-1', email: 'admin@secureguard.io', role: UserRole.SUPER_ADMIN };

  beforeEach(() => {
    db.users.clear();
    db.sessions.clear();
  });

  it('rejects createUser payloads missing email or password with ZodError instead of throwing TypeError or using default password', async () => {
    await expect(
      UsersController.createUser({ user: adminUser, body: { firstName: 'Jane', lastName: 'Doe' } } as any, createRes())
    ).rejects.toBeInstanceOf(ZodError);

    await expect(
      UsersController.createUser(
        { user: adminUser, body: { email: 'jane@secureguard.io', firstName: 'Jane', lastName: 'Doe' } } as any,
        createRes()
      )
    ).rejects.toBeInstanceOf(ZodError);
  });

  it('prevents mass assignment in updateUser and strips twoFactorSecret', async () => {
    const createResObj = createRes();
    await UsersController.createUser(
      {
        user: adminUser,
        body: {
          email: 'sec@secureguard.io',
          password: 'StrongPassword!99',
          firstName: 'Sec',
          lastName: 'Analyst'
        }
      } as any,
      createResObj
    );
    const createdId = createResObj.payload.data.id;
    db.users.findByIdAndUpdate(createdId, { twoFactorSecret: 'JBSWY3DPEHPK3PXP' });

    const updateRes = createRes();
    await UsersController.updateUser(
      {
        user: adminUser,
        params: { id: createdId },
        body: {
          title: 'Lead Analyst',
          id: 'hijacked-id',
          failedLoginAttempts: 999,
          twoFactorSecret: 'hijacked-secret'
        }
      } as any,
      updateRes
    );

    expect(updateRes.statusCode).toBe(200);
    expect(updateRes.payload.data.id).toBe(createdId);
    expect(updateRes.payload.data.title).toBe('Lead Analyst');
    expect(updateRes.payload.data.failedLoginAttempts).toBe(0);
    expect(updateRes.payload.data.twoFactorSecret).toBeUndefined();
    expect(updateRes.payload.data.passwordHash).toBeUndefined();
  });

  it('revokes active sessions when toggleLock locks a user account', async () => {
    const user = db.users.create({
      email: 'locked@secureguard.io',
      passwordHash: 'hash',
      firstName: 'Lock',
      lastName: 'Target',
      role: UserRole.VIEWER,
      status: UserStatus.ACTIVE,
      twoFactorSecret: 'SECRET'
    });
    db.sessions.create({ id: 'sess-lock-1', userId: user.id, isValid: true });

    const res = createRes();
    await UsersController.toggleLock({ user: adminUser, params: { id: user.id } } as any, res);

    expect(res.statusCode).toBe(200);
    expect(res.payload.data.status).toBe(UserStatus.LOCKED);
    expect(res.payload.data.twoFactorSecret).toBeUndefined();
    expect(db.sessions.find({ userId: user.id, isValid: true }).length).toBe(0);
  });
});
