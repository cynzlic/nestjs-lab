import type { ExecutionContext } from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { CsrfOriginVerifier } from '@/core/http/csrf-origin.verifier';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import type { OperationRegistryService } from '@/modules/authorization/application/services/operation-registry.service';
import type { RequestAuthorizationService } from '@/modules/authorization/application/services/request-authorization.service';
import { AuthorizationUnavailableError } from '@/modules/authorization/domain/errors/authorization.errors';
import type { DeclarationResolution } from '@/modules/authorization/domain/policies/operation-declaration.policy';
import {
  AuthorizationGuard,
  routePatternOf,
  type AuthorizationRequest,
} from './authorization.guard';

function contextFor(
  request: Partial<AuthorizationRequest>,
  type = 'http',
): ExecutionContext {
  return {
    getType: () => type,
    getHandler: () => 'handler',
    getClass: () => 'controller',
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
}

describe('AuthorizationGuard', () => {
  const resolve = jest.fn<DeclarationResolution, [unknown, unknown]>();
  const authorize = jest.fn();
  const audit = { record: jest.fn() };
  const guard = new AuthorizationGuard(
    { resolve } as unknown as OperationRegistryService,
    { authorize } as unknown as RequestAuthorizationService,
    new CsrfOriginVerifier(makeConfig()),
    audit,
  );

  const protectedOp: DeclarationResolution = {
    ok: true,
    operation: {
      kind: 'protected',
      name: 'users.delete',
      required: { permission: 'users', action: 'delete' },
      critical: false,
    },
  };

  beforeEach(() => {
    resolve.mockReset();
    authorize.mockReset();
    audit.record.mockReset();
  });

  it('returns 503 without invoking the chain for a defective declaration', async () => {
    resolve.mockReturnValue({ ok: false, defect: 'missing' });

    await expect(
      guard.canActivate(
        contextFor({ id: 'req-9', headers: {}, method: 'GET' }),
      ),
    ).rejects.toBeInstanceOf(AuthorizationUnavailableError);
    expect(authorize).not.toHaveBeenCalled();
    expect(audit.record).toHaveBeenCalledWith('authz.unavailable', {
      requestId: 'req-9',
      dependency: 'route_config',
      defect: 'missing',
    });
  });

  it('fails closed for non-HTTP contexts', async () => {
    await expect(
      guard.canActivate(contextFor({ headers: {} }, 'rpc')),
    ).rejects.toBeInstanceOf(AuthorizationUnavailableError);
    expect(resolve).not.toHaveBeenCalled();
  });

  it('bypasses the chain for public operations even with stray cookies', async () => {
    resolve.mockReturnValue({
      ok: true,
      operation: { kind: 'public', name: 'auth.login' },
    });
    const request = {
      headers: {},
      method: 'POST',
      cookies: { access_token: 'garbage' },
    };

    await expect(guard.canActivate(contextFor(request))).resolves.toBe(true);
    expect(authorize).not.toHaveBeenCalled();
    expect(request).not.toHaveProperty('auth');
  });

  it('reads the access token only from the access_token cookie', async () => {
    resolve.mockReturnValue(protectedOp);
    authorize.mockResolvedValue({ mode: 'session', userId: 'u1' });
    const request = {
      id: 'req-1',
      ip: '198.51.100.1',
      method: 'GET',
      headers: { authorization: 'Bearer header-token' },
      query: { access_token: 'query-token' },
      body: { access_token: 'body-token' },
      cookies: { access_token: 'cookie-token' },
    } as unknown as AuthorizationRequest;

    await guard.canActivate(contextFor(request));

    expect(authorize).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: protectedOp.ok && protectedOp.operation,
      accessToken: 'cookie-token',
      receipt: undefined,
      csrfPassed: true,
      ip: '198.51.100.1',
    });
    expect(request.auth).toEqual({ userId: 'u1' });
    expect(request.authorization).toEqual({ mode: 'session', userId: 'u1' });
  });

  it('passes undefined when no cookie is present (Authorization header ignored)', async () => {
    resolve.mockReturnValue(protectedOp);
    authorize.mockResolvedValue({ mode: 'session', userId: 'u1' });

    await guard.canActivate(
      contextFor({
        method: 'GET',
        headers: { authorization: 'Bearer header-token' },
      }),
    );

    expect(authorize).toHaveBeenCalledWith(
      expect.objectContaining({ accessToken: undefined, requestId: '' }),
    );
  });

  it('reports cross-origin state-changing requests as CSRF failures', async () => {
    resolve.mockReturnValue(protectedOp);
    authorize.mockResolvedValue({ mode: 'session', userId: 'u1' });

    await guard.canActivate(
      contextFor({
        method: 'DELETE',
        headers: { origin: 'https://evil.example' },
      }),
    );

    expect(authorize).toHaveBeenCalledWith(
      expect.objectContaining({ csrfPassed: false }),
    );
  });

  describe('receipt operations', () => {
    const receiptOp: DeclarationResolution = {
      ok: true,
      operation: {
        kind: 'receipt',
        name: 'users.delete_self',
        receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
        fallback: null,
        critical: true,
      },
    };

    it('passes the declared receipt header case-insensitively', async () => {
      resolve.mockReturnValue(receiptOp);
      authorize.mockResolvedValue({ mode: 'receipt', subjectId: 'u5' });
      const request = {
        method: 'POST',
        headers: { 'deletion-receipt': 'rcpt' },
      } as unknown as AuthorizationRequest;

      await guard.canActivate(contextFor(request));

      expect(authorize).toHaveBeenCalledWith(
        expect.objectContaining({ receipt: 'rcpt' }),
      );
      expect(request.auth).toBeUndefined();
      expect(request.authorization).toEqual({
        mode: 'receipt',
        subjectId: 'u5',
      });
    });

    it('detects receipt headers that Node joined into one value', async () => {
      resolve.mockReturnValue(receiptOp);
      authorize.mockResolvedValue({ mode: 'receipt', subjectId: 'u5' });

      await guard.canActivate(
        contextFor({
          method: 'POST',
          headers: { 'deletion-receipt': 'a, b' },
          raw: {
            rawHeaders: ['Deletion-Receipt', 'a', 'deletion-receipt', 'b'],
          },
        } as unknown as AuthorizationRequest),
      );

      expect(authorize).toHaveBeenCalledWith(
        expect.objectContaining({ receipt: '' }),
      );
    });

    it('collapses duplicated receipt headers to an invalid value', async () => {
      resolve.mockReturnValue(receiptOp);
      authorize.mockResolvedValue({ mode: 'receipt', subjectId: 'u5' });

      await guard.canActivate(
        contextFor({
          method: 'POST',
          headers: { 'deletion-receipt': ['a', 'b'] },
        } as unknown as AuthorizationRequest),
      );

      expect(authorize).toHaveBeenCalledWith(
        expect.objectContaining({ receipt: '' }),
      );
    });
  });
});

describe('routePatternOf', () => {
  it('uses the declared route pattern, never the concrete URL', () => {
    expect(
      routePatternOf({
        method: 'GET',
        url: '/users/abc/photo',
        routeOptions: { url: '/users/:userId/photo' },
      } as unknown as FastifyRequest),
    ).toBe('GET /users/:userId/photo');
    expect(
      routePatternOf({ method: 'GET', url: '/x' } as unknown as FastifyRequest),
    ).toBeUndefined();
  });
});
