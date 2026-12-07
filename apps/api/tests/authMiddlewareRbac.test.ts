import { describe, it, expect, beforeAll } from 'vitest';
import { authenticate, requirePermission, requireRole } from '../src/middleware/auth';
import { generateTokenPair } from '@secureguard/security';
import { PERMISSIONS } from '@secureguard/config';
import { UserRole, type IUser } from '@secureguard/types';
import { apiRouter } from '../src/routes';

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

describe('Auth middleware and reports RBAC enforcement', () => {
  beforeAll(() => {
    process.env.JWT_SECRET = 'vitest-access-secret-123456';
    process.env.JWT_REFRESH_SECRET = 'vitest-refresh-secret-123456';
  });

  it('rejects empty or whitespace-only Bearer headers before verifying', () => {
    let nextCalled = false;
    const res = createRes();
    authenticate({ headers: { authorization: 'Bearer    ' } } as any, res, () => {
      nextCalled = true;
    });
    expect(nextCalled).toBe(false);
    expect(res.statusCode).toBe(401);
  });

  it('accepts valid Bearer token (case-insensitive scheme) and attaches req.user', () => {
    const user = { id: 'u-2', email: 'viewer@secureguard.io', role: UserRole.VIEWER } as IUser;
    const { accessToken } = generateTokenPair(user, 'sess-2');
    const req: any = { headers: { authorization: `bearer ${accessToken}` } };
    const res = createRes();
    let nextCalled = false;

    authenticate(req, res, () => {
      nextCalled = true;
    });

    expect(nextCalled).toBe(true);
    expect(req.user?.userId).toBe('u-2');
  });

  it('enforces requirePermission and requireRole boundaries', () => {
    const permGuard = requirePermission(PERMISSIONS.REPORTS_EXPORT);
    const viewerRes = createRes();
    let nextCalled = false;
    permGuard({ user: { role: UserRole.VIEWER } } as any, viewerRes, () => {
      nextCalled = true;
    });
    expect(nextCalled).toBe(false);
    expect(viewerRes.statusCode).toBe(403);

    const roleGuard = requireRole(UserRole.SECURITY_ADMIN);
    const adminRes = createRes();
    roleGuard({ user: { role: UserRole.SUPER_ADMIN } } as any, adminRes, () => {
      nextCalled = true;
    });
    expect(nextCalled).toBe(true);
  });

  it('requires permissions on report download and delete routes', () => {
    const reportsLayer = (apiRouter as any).stack.find(
      (layer: any) => layer.regexp?.source?.includes('reports')
    );
    expect(reportsLayer).toBeTruthy();

    const subStack = reportsLayer.handle.stack;
    const downloadRoute = subStack.find((l: any) => l.route?.path === '/:id/download');
    const deleteRoute = subStack.find((l: any) => l.route?.path === '/:id' && l.route.methods.delete);

    // Expect at least 2 handlers: requirePermission(...) + controller handler
    expect(downloadRoute.route.stack.length).toBeGreaterThanOrEqual(2);
    expect(deleteRoute.route.stack.length).toBeGreaterThanOrEqual(2);
  });
});
