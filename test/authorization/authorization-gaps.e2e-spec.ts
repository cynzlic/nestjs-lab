import { Controller, Get, Post } from '@nestjs/common';
import { sign } from 'jsonwebtoken';
import type { Response } from 'light-my-request';
import { UserEntity } from '@auth/domain/entities/user.entity';
import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RolePermissionEntity } from '@/modules/rbac/domain/entities/role-permission.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { AUDIT_SINK_PORT } from '@/modules/authorization/application/ports/audit-sink.port';
import {
  RECEIPT_VERIFIERS,
  type ReceiptVerifierPort,
} from '@/modules/authorization/application/ports/receipt-verifier.port';
import type { AuthorizationGrant } from '@/modules/authorization/application/services/request-authorization.service';
import { Grant } from '@/modules/authorization/presentation/http/decorators/authorization-grant.decorator';
import { Operation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import {
  type AuthHttpHarness,
  type HttpMethod,
  type RequestOptions,
  PASSWORD,
  cookieValue,
  createAuthHttpHarness,
} from '../auth/auth-http.harness';

const handlerCalls: string[] = [];

@Controller('gaps')
class GapsController {
  @Get('item')
  @Operation({ name: 'gaps.read', permission: 'gaps@read' })
  read(): { ok: true } {
    handlerCalls.push('gaps.read');
    return { ok: true };
  }

  @Post('echo')
  @Operation({ name: 'gaps.echo', permission: 'gaps@read' })
  echo(): { ok: true } {
    handlerCalls.push('gaps.echo');
    return { ok: true };
  }

  @Post('receipt-only')
  @Operation({
    name: 'gaps.receipt_only',
    receipt: { header: 'Gaps-Receipt', verifier: 'gaps' },
  })
  receiptOnly(@Grant() grant: AuthorizationGrant): { mode: string } {
    handlerCalls.push('gaps.receipt_only');
    return { mode: grant.mode };
  }
}

const VALID_RECEIPT = 'gaps-rcpt-valid-0001';

interface Repository {
  find(options: object): Promise<object[]>;
  findOne(options: object): Promise<object | null>;
  update(
    where: Record<string, unknown>,
    changes: Record<string, unknown>,
  ): Promise<{ affected: number }>;
}
type EntityArg = Parameters<InMemoryDataSource['getRepository']>[0];

describe('Request authorization chain gaps (integration)', () => {
  let h: AuthHttpHarness;
  let userId: string;
  let access: string;
  let sinkLines: string[];
  let policyVersion: number;

  const receiptVerifier: ReceiptVerifierPort = {
    verify: (receipt) =>
      Promise.resolve(
        receipt === VALID_RECEIPT
          ? { ok: true, subjectId: userId }
          : { ok: false },
      ),
  };

  const forge = (
    claims: Record<string, unknown>,
    omit: readonly string[] = [],
  ): string => {
    const now = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {
      sub: userId,
      iss: TEST_AUTH_ENV.JWT_ISSUER,
      aud: TEST_AUTH_ENV.JWT_AUDIENCE,
      iat: now,
      exp: now + 900,
      token_use: 'access',
      ...claims,
    };
    for (const key of omit) {
      delete payload[key];
    }
    return sign(payload, TEST_AUTH_ENV.JWT_ACCESS_SECRET, {
      algorithm: 'HS256',
      noTimestamp: omit.includes('iat'),
    });
  };

  const bumpPolicy = async () => {
    policyVersion += 1;
    await h.db
      .getRepository(RbacPolicyEntity)
      .update({ id: 1 }, { version: String(policyVersion) });
  };

  const grant = async (permission: string, action: string) => {
    h.db.seed(RolePermissionEntity, [
      Object.assign(new RolePermissionEntity(), {
        roleId: h.userRoleId,
        permission,
        action,
      }),
    ]);
    await bumpPolicy();
  };

  const call = (
    method: HttpMethod,
    url: string,
    options: RequestOptions = {},
  ) =>
    h.request(method, url, {
      cookies: { access_token: access },
      ...options,
    });

  const auditLines = () =>
    sinkLines.map((line) => JSON.parse(line) as Record<string, string>);

  const expectDenied = (res: Response, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    expect(res.json<Record<string, unknown>>()).toMatchObject({ code });
    expect(handlerCalls).toEqual([]);
  };

  const failRepository = (
    target: EntityArg,
    method: 'find' | 'findOne',
  ): EntityArg[] => {
    const original = (entity: EntityArg): Repository =>
      InMemoryDataSource.prototype.getRepository.call(
        h.db,
        entity,
      ) as Repository;
    const seen: EntityArg[] = [];
    jest.spyOn(h.db, 'getRepository').mockImplementation((entity) => {
      seen.push(entity);
      const repository = original(entity);
      if (entity !== target) {
        return repository;
      }
      return {
        ...repository,
        [method]: () =>
          Promise.reject(new Error('Connection terminated unexpectedly')),
      };
    });
    return seen;
  };

  beforeEach(async () => {
    handlerCalls.length = 0;
    sinkLines = [];
    policyVersion = 1;
    h = await createAuthHttpHarness(
      {},
      {
        controllers: [GapsController],
        providerOverrides: [
          [RECEIPT_VERIFIERS, new Map([['gaps', receiptVerifier]])],
          [
            AUDIT_SINK_PORT,
            {
              write: (line: string) => {
                sinkLines.push(line);
              },
            },
          ],
        ],
      },
    );
    userId = await h.seedUser('gaps@example.com');
    const res = await h.post('/auth/login', {
      body: { email: 'gaps@example.com', password: PASSWORD },
    });
    expect(res.statusCode).toBe(204);
    access = cookieValue(res, 'access_token') ?? '';
    await grant('gaps', 'read');
  });

  afterEach(async () => {
    jest.restoreAllMocks();
    await h.close();
  });

  describe('access token transport', () => {
    it('rejects an access token supplied only in the JSON body with 401', async () => {
      const res = await call('POST', '/gaps/echo', {
        cookies: {},
        body: { access_token: access, accessToken: access },
      });
      expectDenied(res, 401, 'invalid_session');
    });

    it('accepts the same token from the cookie on the same route', async () => {
      const res = await call('POST', '/gaps/echo');
      expect(res.statusCode).toBe(201);
      expect(handlerCalls).toEqual(['gaps.echo']);
    });
  });

  describe('required JWT claims', () => {
    it.each(['iat', 'exp', 'sub'])(
      'rejects a token missing %s with 401',
      async (claim) => {
        const res = await call('GET', '/gaps/item', {
          cookies: { access_token: forge({}, [claim]) },
        });
        expectDenied(res, 401, 'invalid_session');
      },
    );
  });

  describe('clock skew tolerance', () => {
    it('accepts a token expired 20s ago (within 30s skew)', async () => {
      const now = Math.floor(Date.now() / 1000);
      const res = await call('GET', '/gaps/item', {
        cookies: { access_token: forge({ iat: now - 920, exp: now - 20 }) },
      });
      expect(res.statusCode).toBe(200);
      expect(handlerCalls).toEqual(['gaps.read']);
    });

    it('rejects a token expired 60s ago (beyond 30s skew) with 401', async () => {
      const now = Math.floor(Date.now() / 1000);
      const res = await call('GET', '/gaps/item', {
        cookies: { access_token: forge({ iat: now - 960, exp: now - 60 }) },
      });
      expectDenied(res, 401, 'invalid_session');
    });
  });

  describe('receipt-only operation without permission fallback', () => {
    it('denies with 403 permission_denied when the receipt header is absent despite a valid session', async () => {
      await grant('users', 'delete');
      const res = await call('POST', '/gaps/receipt-only');
      expectDenied(res, 403, 'permission_denied');
      expect(auditLines()).toContainEqual(
        expect.objectContaining({
          event: 'authz.receipt.rejected',
          operation: 'gaps.receipt_only',
        }),
      );
    });

    it('accepts a valid receipt without cookies', async () => {
      const res = await call('POST', '/gaps/receipt-only', {
        cookies: {},
        headers: { 'gaps-receipt': VALID_RECEIPT },
      });
      expect(res.statusCode).toBe(201);
      expect(res.json()).toEqual({ mode: 'receipt' });
      expect(handlerCalls).toEqual(['gaps.receipt_only']);
    });
  });

  describe('RBAC store failures', () => {
    it('returns 503 when the role-assignment read fails after a successful user lookup', async () => {
      expect((await call('GET', '/gaps/item')).statusCode).toBe(200);
      handlerCalls.length = 0;
      const seen = failRepository(UserRoleEntity, 'find');

      const res = await call('GET', '/gaps/item');

      expectDenied(res, 503, 'authorization_unavailable');
      expect(seen).toContain(UserEntity);
      expect(seen.indexOf(UserEntity)).toBeLessThan(
        seen.indexOf(UserRoleEntity),
      );
      expect(auditLines()).toContainEqual(
        expect.objectContaining({
          event: 'authz.unavailable',
          operation: 'gaps.read',
          dependency: 'rbac_policy',
          actorUserId: userId,
        }),
      );
    });

    it('returns 503 without stale fallback when grants reload fails after a version bump', async () => {
      expect((await call('GET', '/gaps/item')).statusCode).toBe(200);
      handlerCalls.length = 0;
      await bumpPolicy();
      const seen = failRepository(RolePermissionEntity, 'find');

      const res = await call('GET', '/gaps/item');

      expectDenied(res, 503, 'authorization_unavailable');
      expect(seen).toContain(RolePermissionEntity);
      expect(seen).not.toContain(UserRoleEntity);
    });
  });

  describe('public auth endpoints under the chain', () => {
    it('keeps POST /auth/login reachable with a garbage access cookie', async () => {
      const res = await h.post('/auth/login', {
        cookies: { access_token: 'garbage' },
        body: { email: 'gaps@example.com', password: 'Wrong password 1' },
      });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ code: 'invalid_credentials' });
      const events = auditLines().map((line) => line.event);
      expect(events).not.toContain('authz.session.rejected');
      expect(events).not.toContain('authz.unavailable');
    });

    it('keeps POST /auth/refresh reachable with a garbage access cookie', async () => {
      const res = await h.post('/auth/refresh', {
        cookies: { access_token: 'garbage' },
      });
      expect(res.statusCode).not.toBe(503);
      expect(res.json()).not.toMatchObject({
        code: 'authorization_unavailable',
      });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ code: 'invalid_session' });
      const events = auditLines().map((line) => line.event);
      expect(events).not.toContain('authz.session.rejected');
      expect(events).not.toContain('authz.unavailable');
    });
  });
});
