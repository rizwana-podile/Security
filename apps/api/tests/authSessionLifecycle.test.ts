import { describe, it, expect, beforeEach } from 'vitest';
import { AuthController } from '../src/controllers/authController';
import { db } from '@secureguard/database';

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

describe('AuthController session lifecycle', () => {
  beforeEach(() => {
    process.env.JWT_SECRET = 'vitest-access-secret-123456';
    process.env.JWT_REFRESH_SECRET = 'vitest-refresh-secret-123456';
    db.users.clear();
    db.sessions.clear();
  });

  it('persists a valid session on register so refreshToken succeeds and invalidates sessions on changePassword', async () => {
    const regRes = createRes();
    await AuthController.register({
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
      body: {
        email: 'analyst@secureguard.io',
        password: 'StrongPassword!2026',
        firstName: 'Asha',
        lastName: 'Rao',
        department: 'SOC',
        title: 'Analyst'
      }
    } as any, regRes);

    expect(regRes.statusCode).toBe(201);
    const refreshToken = regRes.payload.data.tokens.refreshToken;
    const userId = regRes.payload.data.user.id;
    expect(db.sessions.find({ userId, isValid: true }).length).toBe(1);

    const refreshRes = createRes();
    await AuthController.refreshToken({ body: { refreshToken } } as any, refreshRes);
    expect(refreshRes.statusCode).toBe(200);
    expect(refreshRes.payload.data.tokens.accessToken).toBeTruthy();

    const changeRes = createRes();
    await AuthController.changePassword({
      user: { userId, email: 'analyst@secureguard.io', role: 'Viewer' },
      body: {
        currentPassword: 'StrongPassword!2026',
        newPassword: 'EvenStronger!2027'
      }
    } as any, changeRes);

    expect(changeRes.statusCode).toBe(200);
    expect(db.sessions.find({ userId, isValid: true }).length).toBe(0);

    const revokedRefreshRes = createRes();
    await AuthController.refreshToken({ body: { refreshToken } } as any, revokedRefreshRes);
    expect(revokedRefreshRes.statusCode).toBe(401);
  });

  it('rejects non-string or empty refreshToken payloads with 400', async () => {
    const res = createRes();
    await AuthController.refreshToken({ body: { refreshToken: { malicious: true } } } as any, res);
    expect(res.statusCode).toBe(400);
  });
});
