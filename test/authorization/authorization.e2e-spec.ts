import {
  BadRequestException,
  Controller,
  Delete,
  Get,
  Param,
  Post,
} from '@nestjs/common';
import { sign } from 'jsonwebtoken';
import type { Response } from 'light-my-request';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RolePermissionEntity } from '@/modules/rbac/domain/entities/role-permission.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { AUDIT_SINK_PORT } from '@/modules/authorization/application/ports/audit-sink.port';
import {
  RECEIPT_VERIFIERS,
  type ReceiptVerifierPort,
} from '@/modules/authorization/application/ports/receipt-verifier.port';
import { AuthorizationHealthService } from '@/modules/authorization/application/services/authorization-health.service';
import type { AuthorizationGrant } from '@/modules/authorization/application/services/request-authorization.service';
import { ResourceAccessService } from '@/modules/authorization/application/services/resource-access.service';
import { Grant } from '@/modules/authorization/presentation/http/decorators/authorization-grant.decorator';
import {
  Operation,
  PublicOperation,
} from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import {
  type AuthHttpHarness,
  type RequestOptions,
  PASSWORD,
  SELF_ORIGIN,
  TRUSTED_ORIGIN,
  cookieValue,
  createAuthHttpHarness,
} from '../auth/auth-http.harness';

interface Doc {
  id: string;
  ownerId: string;
  body: string;
}

const docs = new Map<string, Doc>();
const handlerCalls: string[] = [];

@Controller('docs')
class DocsController {
  constructor(private readonly access: ResourceAccessService) {}

  @Get('public')
  @PublicOperation('docs.public')
  open(): { ok: true } {
    handlerCalls.push('docs.public');
    return { ok: true };
  }

  @Get('undeclared')
  undeclared(): void {
    handlerCalls.push('docs.undeclared');
  }

  @Get('conflicting')
  @Operation({
    name: 'docs.conflicting',
    public: true,
    permission: 'docs@read',
  })
  conflicting(): void {
    handlerCalls.push('docs.conflicting');
  }

  @Post('validate')
  @Operation({ name: 'docs.validate', permission: 'docs@read' })
  validate(): void {
    handlerCalls.push('docs.validate');
    throw new BadRequestException({ code: 'invalid_title' });
  }

  @Get('crash')
  @Operation({ name: 'docs.crash', permission: 'docs@read' })
  crash(): void {
    handlerCalls.push('docs.crash');
    throw new Error('handler bug');
  }

  @Get(':id')
  @Operation({ name: 'docs.read', permission: 'docs@read' })
  async read(
    @Param('id') id: string,
    @Grant() grant: AuthorizationGrant,
  ): Promise<{ id: string }> {
    handlerCalls.push('docs.read');
    const doc = await this.access.loadAuthorized(grant, {
      resourceId: id,
      load: () => Promise.resolve(docs.get(id) ?? null),
      isAccessibleBy: (resource, g) =>
        g.mode === 'session' && resource.ownerId === g.userId,
    });
    return { id: doc.id };
  }

  @Delete(':id')
  @Operation({ name: 'docs.delete', permission: 'docs@delete', critical: true })
  remove(@Param('id') id: string): { deleted: string } {
    handlerCalls.push('docs.delete');
    return { deleted: id };
  }

  @Post('account/delete')
  @Operation({
    name: 'account.delete',
    permission: 'users@delete',
    receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
    critical: true,
  })
  deleteAccount(@Grant() grant: AuthorizationGrant): { mode: string } {
    handlerCalls.push('account.delete');
    return { mode: grant.mode };
  }
}

const VALID_RECEIPT = 'rcpt-valid-0001';

describe('Request authorization chain (integration)', () => {
  let h: AuthHttpHarness;
  let userId: string;
  let access: string;
  let receiptSubject: string;
  let sinkFailing: boolean;
  let sinkLines: string[];
  let policyVersion: number;

  const receiptVerifier: ReceiptVerifierPort = {
    verify: (receipt) =>
      Promise.resolve(
        receipt === VALID_RECEIPT
          ? { ok: true, subjectId: receiptSubject }
          : { ok: false },
      ),
  };

  const forge = (
    claims: Record<string, unknown>,
    key: string = TEST_AUTH_ENV.JWT_ACCESS_SECRET,
  ) => {
    const now = Math.floor(Date.now() / 1000);
    return sign(
      {
        sub: userId,
        iss: TEST_AUTH_ENV.JWT_ISSUER,
        aud: TEST_AUTH_ENV.JWT_AUDIENCE,
        iat: now,
        exp: now + 900,
        token_use: 'access',
        ...claims,
      },
      key,
      { algorithm: 'HS256' },
    );
  };

  const login = async (email: string): Promise<string> => {
    const res = await h.post('/auth/login', {
      body: { email, password: PASSWORD },
    });
    expect(res.statusCode).toBe(204);
    return cookieValue(res, 'access_token') ?? '';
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
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    options: RequestOptions = {},
  ) =>
    h.request(method, url, {
      cookies: { access_token: access },
      ...options,
    });

  const auditLines = () =>
    sinkLines.map((line) => JSON.parse(line) as Record<string, string>);

  const expectSafeBody = (res: Response, code: string) => {
    const body = res.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual(['code', 'message']);
    expect(body.code).toBe(code);
    const raw = res.body;
    for (const leak of [
      userId,
      access,
      'docs@',
      'users@',
      'active',
      'version',
    ]) {
      expect(raw).not.toContain(leak);
    }
    expect(res.headers['set-cookie']).toBeUndefined();
  };

  beforeEach(async () => {
    docs.clear();
    handlerCalls.length = 0;
    sinkFailing = false;
    sinkLines = [];
    policyVersion = 1;
    h = await createAuthHttpHarness(
      {},
      {
        controllers: [DocsController],
        providerOverrides: [
          [RECEIPT_VERIFIERS, new Map([['deletion', receiptVerifier]])],
          [
            AUDIT_SINK_PORT,
            {
              write: (line: string) => {
                if (sinkFailing) {
                  throw new Error('sink down');
                }
                sinkLines.push(line);
              },
            },
          ],
        ],
      },
    );
    userId = await h.seedUser('alice@example.com');
    receiptSubject = userId;
    access = await login('alice@example.com');
    await grant('docs', 'read');
    docs.set('d-own', { id: 'd-own', ownerId: userId, body: 'mine' });
    docs.set('d-other', { id: 'd-other', ownerId: 'someone-else', body: 'x' });
  });

  afterEach(async () => {
    await h.close();
  });

  describe('1. operation metadata', () => {
    it('serves public operations and ignores stray invalid cookies', async () => {
      const res = await call('GET', '/docs/public', {
        cookies: { access_token: 'not-a-jwt' },
      });
      expect(res.statusCode).toBe(200);
      expect(handlerCalls).toEqual(['docs.public']);
    });

    it.each(['/docs/undeclared', '/docs/conflicting'])(
      'returns 503 for %s without running the handler',
      async (url) => {
        const res = await call('GET', url);
        expect(res.statusCode).toBe(503);
        expectSafeBody(res, 'authorization_unavailable');
        expect(handlerCalls).toEqual([]);
      },
    );

    it('blocks readiness while declarations are defective', () => {
      const readiness = h.app.get(AuthorizationHealthService).readiness();
      expect(readiness).toEqual({ ready: false, routeDefects: 2 });
      const defects = auditLines().filter(
        (line) => line.event === 'authz.declaration.defect',
      );
      expect(defects).toEqual(
        expect.arrayContaining([
          {
            event: 'authz.declaration.defect',
            route: 'GET /docs/undeclared',
            defect: 'missing',
          },
          {
            event: 'authz.declaration.defect',
            route: 'GET /docs/conflicting',
            defect: 'conflicting',
          },
        ]),
      );
    });
  });

  describe('2. access JWT from the HttpOnly cookie only', () => {
    it('allows a valid cookie session', async () => {
      const res = await call('GET', '/docs/d-own');
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ id: 'd-own' });
    });

    it.each<[string, RequestOptions]>([
      ['no cookie', { cookies: {} }],
      [
        'Authorization bearer only',
        { cookies: {}, headers: { authorization: 'Bearer TOKEN' } },
      ],
      [
        'custom header only',
        { cookies: {}, headers: { 'x-access-token': 'TOKEN' } },
      ],
    ])('rejects %s with 401', async (_label, options) => {
      const resolved: RequestOptions = {
        ...options,
        headers: Object.fromEntries(
          Object.entries(options.headers ?? {}).map(([k, v]) => [
            k,
            v.replace('TOKEN', access),
          ]),
        ),
      };
      const res = await call('GET', '/docs/d-own', resolved);
      expect(res.statusCode).toBe(401);
      expectSafeBody(res, 'invalid_session');
      expect(handlerCalls).toEqual([]);
    });

    it('ignores a token passed in the query string', async () => {
      const res = await call('GET', `/docs/d-own?access_token=${access}`, {
        cookies: {},
      });
      expect(res.statusCode).toBe(401);
    });

    it.each<[string, () => string]>([
      ['bad signature', () => forge({}, 'x'.repeat(48))],
      ['refresh key', () => forge({}, TEST_AUTH_ENV.JWT_REFRESH_SECRET)],
      ['expired', () => forge({ iat: 1000, exp: 1900 })],
      [
        'future iat',
        () => forge({ iat: Math.floor(Date.now() / 1000) + 3600 }),
      ],
      ['wrong issuer', () => forge({ iss: 'evil' })],
      ['wrong audience', () => forge({ aud: 'evil' })],
      ['empty sub', () => forge({ sub: '' })],
      ['token_use refresh', () => forge({ token_use: 'refresh' })],
      ['role claim smuggled', () => forge({ roles: ['admin'] })],
      [
        'alg none',
        () => {
          const [, payload] = forge({}).split('.');
          return `eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.${payload}.`;
        },
      ],
    ])('rejects %s with 401 before RBAC', async (_label, token) => {
      const res = await call('GET', '/docs/d-own', {
        cookies: { access_token: token() },
      });
      expect(res.statusCode).toBe(401);
      expectSafeBody(res, 'invalid_session');
      expect(handlerCalls).toEqual([]);
      expect(
        auditLines().some((line) => line.event.startsWith('authz.permission')),
      ).toBe(false);
    });
  });

  describe('3. user status', () => {
    it.each<UserStatus>([
      USER_STATUSES.PENDING,
      USER_STATUSES.BLOCKED,
      USER_STATUSES.DELETING,
      USER_STATUSES.DELETED,
    ])('rejects a %s user with 401', async (status) => {
      await h.db.getRepository(UserEntity).update({ id: userId }, { status });
      const res = await call('GET', '/docs/d-own');
      expect(res.statusCode).toBe(401);
      expectSafeBody(res, 'invalid_session');
    });

    it('rejects a token for a missing user with 401', async () => {
      const res = await call('GET', '/docs/d-own', {
        cookies: {
          access_token: forge({ sub: '00000000-0000-4000-8000-000000000000' }),
        },
      });
      expect(res.statusCode).toBe(401);
    });

    it('returns 503 when the users DB is unavailable', async () => {
      h.db.failNext(new Error('Connection terminated unexpectedly'));
      const res = await call('GET', '/docs/d-own');
      expect(res.statusCode).toBe(503);
      expectSafeBody(res, 'authorization_unavailable');
      expect(handlerCalls).toEqual([]);
    });
  });

  describe('4. CSRF for state-changing requests', () => {
    beforeEach(() => grant('docs', 'delete'));

    it('allows same-origin state-changing requests', async () => {
      const res = await call('DELETE', '/docs/d-own', {
        headers: { origin: SELF_ORIGIN },
      });
      expect(res.statusCode).toBe(200);
    });

    it('allows a trusted cross-origin request with X-CSRF-Protection: 1', async () => {
      const res = await call('DELETE', '/docs/d-own', {
        headers: { origin: TRUSTED_ORIGIN, 'x-csrf-protection': '1' },
      });
      expect(res.statusCode).toBe(200);
    });

    it.each<[string, Record<string, string>]>([
      [
        'untrusted origin',
        { origin: 'https://evil.example', 'x-csrf-protection': '1' },
      ],
      ['trusted origin without header', { origin: TRUSTED_ORIGIN }],
      [
        'cross-site fetch without origin',
        { origin: '', 'sec-fetch-site': 'cross-site' },
      ],
    ])('rejects %s with 403 csrf_rejected', async (_label, headers) => {
      const res = await call('DELETE', '/docs/d-own', { headers });
      expect(res.statusCode).toBe(403);
      expectSafeBody(res, 'csrf_rejected');
      expect(handlerCalls).toEqual([]);
    });

    it('reports a missing session as 401, not 403, even from a hostile origin', async () => {
      const res = await call('DELETE', '/docs/d-own', {
        cookies: {},
        headers: { origin: 'https://evil.example' },
      });
      expect(res.statusCode).toBe(401);
    });

    it('does not apply CSRF to safe methods', async () => {
      const res = await call('GET', '/docs/d-own', {
        headers: { origin: 'https://evil.example' },
      });
      expect(res.statusCode).toBe(200);
    });
  });

  describe('5–7. RBAC from server metadata and versioned snapshot', () => {
    it('denies with 403 permission_denied before loading the resource (no 404 leak)', async () => {
      const res = await call('DELETE', '/docs/does-not-exist');
      expect(res.statusCode).toBe(403);
      expectSafeBody(res, 'permission_denied');
      expect(handlerCalls).toEqual([]);
    });

    it('ignores client-supplied roles and permissions', async () => {
      const res = await call(
        'DELETE',
        '/docs/d-own?role=admin&permission=docs@delete',
        {
          headers: { 'x-roles': 'admin', 'x-permission': 'docs@delete' },
          body: { roles: ['admin'] },
        },
      );
      expect(res.statusCode).toBe(403);
    });

    it('picks up a new grant once the policy version moves', async () => {
      expect((await call('DELETE', '/docs/d-own')).statusCode).toBe(403);
      await grant('docs', 'delete');
      expect((await call('DELETE', '/docs/d-own')).statusCode).toBe(200);
    });

    it('swaps out a revoked grant on the next version', async () => {
      expect((await call('GET', '/docs/d-own')).statusCode).toBe(200);
      h.db.clear(RolePermissionEntity);
      await bumpPolicy();
      expect((await call('GET', '/docs/d-own')).statusCode).toBe(403);
    });

    it('denies as soon as the role assignment is removed', async () => {
      h.db.clear(UserRoleEntity);
      expect((await call('GET', '/docs/d-own')).statusCode).toBe(403);
    });

    it('returns 503 without stale fallback when the policy version is unreadable', async () => {
      expect((await call('GET', '/docs/d-own')).statusCode).toBe(200);
      h.db.clear(RbacPolicyEntity);

      const res = await call('GET', '/docs/d-own');
      expect(res.statusCode).toBe(503);
      expectSafeBody(res, 'authorization_unavailable');
      expect(handlerCalls).toEqual(['docs.read']);
    });

    it('logs the RBAC decision with the required fields and without resource ids', async () => {
      await call('DELETE', '/docs/d-own');
      const denied = auditLines().find(
        (line) => line.event === 'authz.permission.denied',
      );
      expect(denied).toEqual({
        event: 'authz.permission.denied',
        requestId: expect.any(String) as string,
        actorUserId: userId,
        operation: 'docs.delete',
        route: 'DELETE /docs/:id',
        permission: 'docs',
        action: 'delete',
        policyVersion: '2',
        decision: 'deny',
      });
      expect(JSON.stringify(denied)).not.toContain('d-own');
    });

    it('logs critical allows', async () => {
      await grant('docs', 'delete');
      await call('DELETE', '/docs/d-own');
      expect(auditLines()).toContainEqual(
        expect.objectContaining({
          event: 'authz.permission.allowed',
          operation: 'docs.delete',
          decision: 'allow',
          policyVersion: '3',
        }),
      );
    });
  });

  describe('8. handler resource checks after RBAC', () => {
    it('returns 404 for a missing resource once RBAC allows', async () => {
      const res = await call('GET', '/docs/missing');
      expect(res.statusCode).toBe(404);
      expect(res.json()).toMatchObject({ code: 'not_found' });
    });

    it('returns 403 ownership_denied for another owner and logs the resource id', async () => {
      const res = await call('GET', '/docs/d-other');
      expect(res.statusCode).toBe(403);
      expectSafeBody(res, 'ownership_denied');
      expect(auditLines()).toContainEqual(
        expect.objectContaining({
          event: 'authz.ownership.denied',
          resourceId: 'd-other',
          actorUserId: userId,
        }),
      );
      expect(sinkLines.join('\n')).not.toContain('"x"');
    });

    it('returns 400 for post-auth business validation only', async () => {
      const ok = await call('POST', '/docs/validate');
      expect(ok.statusCode).toBe(400);
      const anon = await call('POST', '/docs/validate', { cookies: {} });
      expect(anon.statusCode).toBe(401);
    });

    it('does not convert handler failures into 401/403', async () => {
      const res = await call('GET', '/docs/crash');
      expect(res.statusCode).toBe(500);
    });
  });

  describe('receipt operations', () => {
    it('accepts a valid receipt without a session or RBAC grant', async () => {
      const res = await call('POST', '/docs/account/delete', {
        cookies: {},
        headers: { 'deletion-receipt': VALID_RECEIPT },
      });
      expect(res.statusCode).toBe(201);
      expect(res.json()).toEqual({ mode: 'receipt' });
      expect([...h.logs.lines, ...sinkLines].join('\n')).not.toContain(
        VALID_RECEIPT,
      );
    });

    it('rejects an invalid receipt with 403 even when a session would allow', async () => {
      await grant('users', 'delete');
      const res = await call('POST', '/docs/account/delete', {
        headers: { 'deletion-receipt': 'forged' },
      });
      expect(res.statusCode).toBe(403);
      expectSafeBody(res, 'permission_denied');
    });

    it('falls back to the session chain when the receipt header is absent', async () => {
      expect(
        (await call('POST', '/docs/account/delete', { cookies: {} }))
          .statusCode,
      ).toBe(401);
      expect((await call('POST', '/docs/account/delete')).statusCode).toBe(403);
      await grant('users', 'delete');
      const res = await call('POST', '/docs/account/delete');
      expect(res.statusCode).toBe(201);
      expect(res.json()).toEqual({ mode: 'session' });
    });
  });

  describe('existing auth routes under the chain', () => {
    it('serves /auth/me through profile@read', async () => {
      await grant('profile', 'read');
      const res = await call('GET', '/auth/me');
      expect(res.statusCode).toBe(200);
    });

    it('keeps login, refresh and logout public', async () => {
      const res = await h.post('/auth/logout', {
        cookies: { access_token: 'garbage' },
      });
      expect(res.statusCode).toBe(204);
    });
  });

  describe('audit channel', () => {
    it('keeps serving when the audit sink fails and reports the channel unhealthy', async () => {
      sinkFailing = true;
      const res = await call('GET', '/docs/d-other');
      expect(res.statusCode).toBe(403);
      expect(
        h.app.get(AuthorizationHealthService).auditChannelStatus().healthy,
      ).toBe(false);
    });

    it('never writes tokens or cookies to the logs', async () => {
      await call('GET', '/docs/d-own');
      await call('GET', '/docs/d-own', {
        cookies: { access_token: forge({ iss: 'x' }) },
      });
      const all = [...h.logs.lines, ...sinkLines].join('\n');
      expect(all).not.toContain(access);
      expect(all).not.toMatch(/access_token=/);
    });
  });
});
