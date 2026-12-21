import type { SessionAccessService } from '@auth/application/services/session-access.service';
import {
  CsrfRejectedError,
  InvalidSessionError,
  ServiceUnavailableError,
} from '@auth/domain/errors/auth.errors';
import type { RbacDecisionService } from '@/modules/rbac/application/services/rbac-decision.service';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import type { ReceiptVerifierPort } from '@/modules/authorization/application/ports/receipt-verifier.port';
import {
  AuthorizationUnavailableError,
  PermissionDeniedError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type {
  ProtectedOperation,
  ReceiptOperation,
} from '@/modules/authorization/domain/policies/operation-declaration.policy';
import {
  RequestAuthorizationService,
  type AuthorizationInput,
} from './request-authorization.service';

const PROTECTED: ProtectedOperation = {
  kind: 'protected',
  name: 'users.delete',
  required: { permission: 'users', action: 'delete' },
  critical: false,
};

const RECEIPT: ReceiptOperation = {
  kind: 'receipt',
  name: 'users.delete_self',
  receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
  fallback: { permission: 'users', action: 'delete' },
  critical: true,
};

function input(
  overrides: Partial<AuthorizationInput> = {},
): AuthorizationInput {
  return {
    requestId: 'req-1',
    operation: PROTECTED,
    accessToken: 'jwt',
    receipt: undefined,
    csrfPassed: true,
    ip: '203.0.113.1',
    ...overrides,
  };
}

describe('RequestAuthorizationService', () => {
  const authenticate = jest.fn();
  const decide = jest.fn();
  const verify = jest.fn();
  const audit = { record: jest.fn() };
  let verifiers: Map<string, ReceiptVerifierPort>;
  let service: RequestAuthorizationService;

  const events = () =>
    audit.record.mock.calls.map(([event]) => event as string);
  const loggedText = () => JSON.stringify(audit.record.mock.calls);

  beforeEach(() => {
    authenticate.mockReset().mockResolvedValue({ userId: 'u1' });
    decide.mockReset().mockResolvedValue({ allowed: true, policyVersion: '7' });
    verify.mockReset();
    audit.record.mockReset();
    verifiers = new Map([['deletion', { verify }]]);
    service = new RequestAuthorizationService(
      { authenticate } as unknown as SessionAccessService,
      { decide } as unknown as RbacDecisionService,
      verifiers,
      audit,
    );
  });

  describe('protected operations', () => {
    it('authenticates, checks CSRF, then asks RBAC with only server metadata', async () => {
      const grant = await service.authorize(input());

      expect(authenticate).toHaveBeenCalledWith('jwt', { ip: '203.0.113.1' });
      expect(decide).toHaveBeenCalledWith({
        userId: 'u1',
        permission: 'users',
        action: 'delete',
      });
      expect(grant).toEqual({
        requestId: 'req-1',
        operation: 'users.delete',
        mode: 'session',
        critical: false,
        userId: 'u1',
        required: { permission: 'users', action: 'delete' },
        policyVersion: '7',
      });
      expect(audit.record).not.toHaveBeenCalled();
    });

    it('returns 401 without RBAC on an invalid session', async () => {
      authenticate.mockRejectedValue(new InvalidSessionError());

      await expect(service.authorize(input())).rejects.toBeInstanceOf(
        InvalidSessionError,
      );
      expect(decide).not.toHaveBeenCalled();
      expect(events()).toEqual(['authz.session.rejected']);
    });

    it('maps a users DB outage to 503 authorization_unavailable', async () => {
      authenticate.mockRejectedValue(new ServiceUnavailableError('database'));

      await expect(service.authorize(input())).rejects.toMatchObject({
        code: 'authorization_unavailable',
        dependency: 'users_db',
      });
      expect(decide).not.toHaveBeenCalled();
    });

    it('fails closed on unexpected session errors', async () => {
      authenticate.mockRejectedValue(new TypeError('boom'));
      await expect(service.authorize(input())).rejects.toBeInstanceOf(
        AuthorizationUnavailableError,
      );
    });

    it('rejects CSRF after identity and before RBAC', async () => {
      await expect(
        service.authorize(input({ csrfPassed: false })),
      ).rejects.toBeInstanceOf(CsrfRejectedError);
      expect(authenticate).toHaveBeenCalled();
      expect(decide).not.toHaveBeenCalled();
      expect(audit.record).toHaveBeenCalledWith('authz.csrf.rejected', {
        requestId: 'req-1',
        operation: 'users.delete',
        actorUserId: 'u1',
        decision: 'deny',
      });
    });

    it('never checks CSRF for a request that failed authentication', async () => {
      authenticate.mockRejectedValue(new InvalidSessionError());
      await expect(
        service.authorize(input({ csrfPassed: false })),
      ).rejects.toBeInstanceOf(InvalidSessionError);
    });

    it('denies with 403 permission_denied and logs the decision fields', async () => {
      decide.mockResolvedValue({ allowed: false, policyVersion: '7' });

      await expect(service.authorize(input())).rejects.toBeInstanceOf(
        PermissionDeniedError,
      );
      expect(audit.record).toHaveBeenCalledWith('authz.permission.denied', {
        requestId: 'req-1',
        operation: 'users.delete',
        actorUserId: 'u1',
        permission: 'users',
        action: 'delete',
        policyVersion: '7',
        decision: 'deny',
      });
    });

    it('returns 503 with no stale fallback when the RBAC snapshot is unavailable', async () => {
      decide.mockRejectedValue(new RbacPolicyUnavailableError('store_failure'));

      await expect(service.authorize(input())).rejects.toMatchObject({
        status: 503,
        dependency: 'rbac_policy',
      });
      expect(events()).toEqual(['authz.unavailable']);
    });

    it('logs allows only for critical operations', async () => {
      await service.authorize(
        input({ operation: { ...PROTECTED, critical: true } }),
      );
      expect(audit.record).toHaveBeenCalledWith('authz.permission.allowed', {
        requestId: 'req-1',
        operation: 'users.delete',
        actorUserId: 'u1',
        permission: 'users',
        action: 'delete',
        policyVersion: '7',
        decision: 'allow',
      });
    });

    it('never logs the access token', async () => {
      authenticate.mockRejectedValue(new InvalidSessionError());
      await service
        .authorize(input({ accessToken: 'secret.jwt.value' }))
        .catch(() => undefined);
      expect(loggedText()).not.toContain('secret.jwt.value');
    });
  });

  describe('receipt operations', () => {
    it('verifies a present receipt without touching the session or RBAC', async () => {
      verify.mockResolvedValue({ ok: true, subjectId: 'u9' });

      const grant = await service.authorize(
        input({ operation: RECEIPT, receipt: 'r-123', accessToken: undefined }),
      );

      expect(verify).toHaveBeenCalledWith('r-123', {
        requestId: 'req-1',
        operation: 'users.delete_self',
      });
      expect(authenticate).not.toHaveBeenCalled();
      expect(decide).not.toHaveBeenCalled();
      expect(grant).toEqual({
        requestId: 'req-1',
        operation: 'users.delete_self',
        mode: 'receipt',
        critical: true,
        subjectId: 'u9',
      });
      expect(events()).toEqual(['authz.receipt.accepted']);
      expect(loggedText()).not.toContain('r-123');
    });

    it('rejects an invalid receipt with 403 and no fallback to session', async () => {
      verify.mockResolvedValue({ ok: false });

      await expect(
        service.authorize(input({ operation: RECEIPT, receipt: 'forged' })),
      ).rejects.toBeInstanceOf(PermissionDeniedError);
      expect(authenticate).not.toHaveBeenCalled();
      expect(events()).toEqual(['authz.receipt.rejected']);
    });

    it('rejects an empty or duplicated receipt header without calling the verifier', async () => {
      await expect(
        service.authorize(input({ operation: RECEIPT, receipt: '' })),
      ).rejects.toBeInstanceOf(PermissionDeniedError);
      expect(verify).not.toHaveBeenCalled();
    });

    it('rejects CSRF before the receipt is verified so it is not consumed', async () => {
      verify.mockResolvedValue({ ok: true, subjectId: 'u9' });
      await expect(
        service.authorize(
          input({ operation: RECEIPT, receipt: 'r', csrfPassed: false }),
        ),
      ).rejects.toBeInstanceOf(CsrfRejectedError);
      expect(verify).not.toHaveBeenCalled();
    });

    it('returns 503 when the verifier throws', async () => {
      verify.mockRejectedValue(new Error('kms down'));
      await expect(
        service.authorize(input({ operation: RECEIPT, receipt: 'r' })),
      ).rejects.toMatchObject({ dependency: 'receipt_verifier' });
    });

    it('returns 503 when the verifier is not registered', async () => {
      verifiers.clear();
      await expect(
        service.authorize(input({ operation: RECEIPT, receipt: 'r' })),
      ).rejects.toMatchObject({ dependency: 'route_config' });
    });

    it('falls back to the protected chain when the receipt header is absent', async () => {
      const grant = await service.authorize(input({ operation: RECEIPT }));

      expect(verify).not.toHaveBeenCalled();
      expect(decide).toHaveBeenCalledWith({
        userId: 'u1',
        permission: 'users',
        action: 'delete',
      });
      expect(grant.mode).toBe('session');
    });

    it('denies when the receipt is absent and no fallback is declared', async () => {
      await expect(
        service.authorize(input({ operation: { ...RECEIPT, fallback: null } })),
      ).rejects.toBeInstanceOf(PermissionDeniedError);
      expect(authenticate).not.toHaveBeenCalled();
    });
  });

  describe('audit route', () => {
    it('records the route pattern on permission denials without target ids', async () => {
      decide.mockResolvedValue({ allowed: false, policyVersion: '7' });
      await expect(
        service.authorize(input({ route: 'GET /users/:userId' })),
      ).rejects.toBeInstanceOf(PermissionDeniedError);
      const [, fields] = audit.record.mock.calls[0] as [
        string,
        Record<string, unknown>,
      ];
      expect(fields).toMatchObject({
        route: 'GET /users/:userId',
        operation: 'users.delete',
        permission: 'users',
        action: 'delete',
      });
      expect(fields).not.toHaveProperty('targetUserId');
      expect(fields).not.toHaveProperty('resourceId');
    });

    it('records the route pattern on session rejections', async () => {
      authenticate.mockRejectedValue(new InvalidSessionError());
      await expect(
        service.authorize(input({ route: 'GET /users/:userId/photo' })),
      ).rejects.toBeInstanceOf(InvalidSessionError);
      expect(audit.record).toHaveBeenCalledWith(
        'authz.session.rejected',
        expect.objectContaining({ route: 'GET /users/:userId/photo' }),
      );
    });
  });
});
