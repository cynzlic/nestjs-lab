import { Controller, Get, Post } from '@nestjs/common';
import type { Response } from 'light-my-request';
import type { DataSource } from 'typeorm';
import { USER_STATUSES, UserEntity } from '@auth/domain/entities/user.entity';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import { buildCorsOptions } from '@/core/http/cors.options';
import { createOpenApiDocument } from '@/core/openapi/openapi.document';
import { Operation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import {
  RBAC_POLICY_STORE_PORT,
  type RbacPolicyStorePort,
} from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RoleAdminService } from '@/modules/rbac/application/services/role-admin.service';
import { RbacBootstrapService } from '@/modules/rbac/application/services/rbac-bootstrap.service';
import { RbacHealthService } from '@/modules/rbac/application/services/rbac-health.service';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { TypeormRbacPolicyStore } from '@/modules/rbac/infrastructure/persistence/typeorm-rbac-policy.store';
import {
  type AuthHttpHarness,
  type HarnessExtras,
  type HttpMethod,
  PASSWORD,
  TRUSTED_ORIGIN,
  cookieValue,
  createAuthHttpHarness,
} from '../auth/auth-http.harness';

const MISSING = '0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10';
const SECRET_DESCRIPTION = 'TOP-SECRET-DESCRIPTION-77';
const handlerCalls: string[] = [];

@Controller('docs')
class DocsController {
  @Get()
  @Operation({ name: 'docs.read', permission: 'docs@read' })
  read(): { ok: true } {
    handlerCalls.push('docs.read');
    return { ok: true };
  }

  @Post()
  @Operation({ name: 'docs.write', permission: 'docs@write' })
  write(): { ok: true } {
    handlerCalls.push('docs.write');
    return { ok: true };
  }

  @Post('archive')
  @Operation({ name: 'docs.archive', permission: 'docs@archive' })
  archive(): { ok: true } {
    handlerCalls.push('docs.archive');
    return { ok: true };
  }
}

type Json = Record<string, unknown>;

interface Session {
  userId: string;
  cookie: string;
}

describe('RBAC admin API (integration)', () => {
  let h: AuthHttpHarness;
  let admin: Session;
  let member: Session;

  const login = async (email: string): Promise<string> => {
    const res = await h.post('/auth/login', {
      body: { email, password: PASSWORD },
    });
    expect(res.statusCode).toBe(204);
    return cookieValue(res, 'access_token') ?? '';
  };

  const as = (
    session: Session | null,
    method: HttpMethod,
    url: string,
    body?: Json,
    headers?: Record<string, string>,
  ): Promise<Response> =>
    h.request(method, url, {
      cookies: session ? { access_token: session.cookie } : {},
      body,
      headers,
    });

  const asAdmin = (method: HttpMethod, url: string, body?: Json) =>
    as(admin, method, url, body);

  const permissionId = (name: string): string =>
    h.db.all(PermissionEntity).find((p) => p.name === name)?.id ?? '';

  const grantId = (role: string, permission: string): string =>
    h.db
      .all(RoleGrantEntity)
      .find(
        (g) =>
          g.roleId === h.roleId(role) &&
          g.permissionId === permissionId(permission),
      )?.id ?? '';

  const auditEvents = (): Json[] =>
    h.logs.lines
      .filter((line) => line.startsWith('{"event"'))
      .map((line) => JSON.parse(line) as Json);

  const expectError = (res: Response, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    expect(res.json<Json>().code).toBe(code);
  };

  const start = async (
    env: Record<string, unknown> = {},
    extras: HarnessExtras = {},
  ) => {
    h = await createAuthHttpHarness(env, {
      controllers: [DocsController],
      ...extras,
    });
    const adminId = await h.seedUser('admin@example.com');
    h.assignRole(adminId, h.roleId('admin'));
    admin = { userId: adminId, cookie: await login('admin@example.com') };
    const memberId = await h.seedUser('member@example.com');
    member = { userId: memberId, cookie: await login('member@example.com') };
  };

  beforeEach(() => {
    handlerCalls.length = 0;
  });

  afterEach(async () => {
    jest.restoreAllMocks();
    await h.close();
  });

  describe('with a bootstrapped admin', () => {
    beforeEach(() => start());

    describe('bootstrap', () => {
      it('seeds the rbac and users permissions, roles and grants', async () => {
        const res = await asAdmin('GET', '/admin/rbac/permissions');
        expect(res.statusCode).toBe(200);
        const permissions = res.json<Json[]>();
        expect(
          permissions.map(({ name, actions }) => ({ name, actions })),
        ).toEqual([
          { name: 'rbac', actions: ['manage'] },
          {
            name: 'users',
            actions: [
              'delete',
              'delete_any',
              'list',
              'read',
              'read_any',
              'update',
              'update_any',
            ],
          },
        ]);
        expect(permissions.some((p) => p.name === 'profile')).toBe(false);
        const grants = (await asAdmin('GET', '/admin/rbac/grants')).json<
          Json[]
        >();
        expect(grants).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              roleId: h.roleId('user'),
              permissionId: permissionId('users'),
              allActions: false,
              actions: ['delete', 'read', 'update'],
            }),
            expect.objectContaining({
              roleId: h.roleId('admin'),
              permissionId: permissionId('rbac'),
              actions: ['manage'],
            }),
            expect.objectContaining({
              roleId: h.roleId('admin'),
              permissionId: permissionId('users'),
              allActions: true,
              actions: [],
            }),
          ]),
        );
      });

      it('serves /auth/me through the bootstrapped users@read grant', async () => {
        expect((await as(member, 'GET', '/auth/me')).statusCode).toBe(200);
      });

      it('does not reseed on a repeated run', async () => {
        const version = h.policyVersion();
        const result = await h.app.get(RbacBootstrapService).bootstrap();
        expect(result.seeded).toBe(false);
        expect(h.policyVersion()).toBe(version);
        expect(h.db.all(PermissionEntity)).toHaveLength(2);
      });

      it('reports readiness once the initial snapshot is loaded', async () => {
        await expect(h.app.get(RbacHealthService).isReady()).resolves.toBe(
          true,
        );
      });
    });

    describe('access control on admin endpoints', () => {
      it.each<[HttpMethod, string]>([
        ['GET', '/admin/rbac/roles'],
        ['POST', '/admin/rbac/roles'],
        ['PUT', `/admin/rbac/roles/${MISSING}`],
        ['DELETE', `/admin/rbac/roles/${MISSING}`],
        ['GET', '/admin/rbac/permissions'],
        ['POST', '/admin/rbac/permissions'],
        ['PUT', `/admin/rbac/permissions/${MISSING}`],
        ['DELETE', `/admin/rbac/permissions/${MISSING}`],
        ['GET', '/admin/rbac/grants'],
        ['POST', '/admin/rbac/grants'],
        ['PUT', `/admin/rbac/grants/${MISSING}`],
        ['DELETE', `/admin/rbac/grants/${MISSING}`],
        ['GET', `/admin/rbac/users/${MISSING}/roles`],
        ['PUT', `/admin/rbac/users/${MISSING}/roles`],
      ])(
        '%s %s returns 403 for a non-admin and 401 without a session',
        async (method, url) => {
          const body = method === 'GET' || method === 'DELETE' ? undefined : {};
          const denied = await as(member, method, url, body);
          expectError(denied, 403, 'permission_denied');
          expect(Object.keys(denied.json<Json>()).sort()).toEqual([
            'code',
            'message',
          ]);
          expect(denied.body).not.toContain('rbac@');
          expectError(
            await as(null, method, url, body),
            401,
            'invalid_session',
          );
        },
      );

      it('ignores roles and permissions supplied by the client', async () => {
        const res = await as(
          member,
          'POST',
          '/admin/rbac/roles?role=admin&permission=rbac@manage',
          { name: 'sneaky', roles: ['admin'], permission: 'rbac@manage' },
          { 'x-roles': 'admin', 'x-permission': 'rbac@manage' },
        );
        expectError(res, 403, 'permission_denied');
        expect(h.db.all(RoleEntity).some((r) => r.name === 'sneaky')).toBe(
          false,
        );
      });

      it('rejects cross-site admin mutations with csrf_rejected', async () => {
        const res = await as(
          admin,
          'POST',
          '/admin/rbac/roles',
          { name: 'editor' },
          { origin: 'https://evil.test' },
        );
        expectError(res, 403, 'csrf_rejected');
        expect(h.db.all(RoleEntity).some((r) => r.name === 'editor')).toBe(
          false,
        );
      });

      it('audits denied checks with actor, permission, action and operation', async () => {
        await as(member, 'GET', '/admin/rbac/roles');
        expect(auditEvents()).toContainEqual(
          expect.objectContaining({
            event: 'authz.permission.denied',
            actorUserId: member.userId,
            permission: 'rbac',
            action: 'manage',
            operation: 'rbac.roles.list',
          }),
        );
        expect(auditEvents()).toContainEqual(
          expect.objectContaining({
            event: 'rbac.admin.rejected',
            status: 403,
            code: 'permission_denied',
            route: '/admin/rbac/roles',
          }),
        );
      });
    });

    describe('roles', () => {
      it('lists roles with the public shape only', async () => {
        const res = await asAdmin('GET', '/admin/rbac/roles');
        expect(res.statusCode).toBe(200);
        const roles = res.json<Json[]>();
        expect(roles.map((r) => r.name)).toEqual(['admin', 'user']);
        for (const role of roles) {
          expect(Object.keys(role).sort()).toEqual([
            'createdAt',
            'description',
            'id',
            'name',
            'updatedAt',
          ]);
        }
      });

      it('creates, updates and deletes a role, bumping the version each time', async () => {
        const before = BigInt(h.policyVersion());
        const created = await asAdmin('POST', '/admin/rbac/roles', {
          name: '  Editor ',
          description: '   ',
          id: MISSING,
        });
        expect(created.statusCode).toBe(201);
        const role = created.json<Json>();
        expect(role).toMatchObject({ name: 'editor', description: null });
        expect(role.id).not.toBe(MISSING);
        expect(BigInt(h.policyVersion())).toBe(before + 1n);

        const updated = await asAdmin(
          'PUT',
          `/admin/rbac/roles/${String(role.id)}`,
          {
            name: 'Writer',
            description: ' Writes things ',
          },
        );
        expect(updated.statusCode).toBe(200);
        expect(updated.json()).toMatchObject({
          name: 'writer',
          description: 'Writes things',
        });

        const removed = await asAdmin(
          'DELETE',
          `/admin/rbac/roles/${String(role.id)}`,
        );
        expect(removed.statusCode).toBe(204);
        expect(BigInt(h.policyVersion())).toBe(before + 3n);
      });

      it.each<[string, Json]>([
        ['bad pattern', { name: '9lives' }],
        ['too long', { name: `a${'b'.repeat(64)}` }],
        ['missing name', {}],
        ['long description', { name: 'ok', description: 'x'.repeat(501) }],
      ])('returns 400 for %s', async (_label, body) => {
        expectError(
          await asAdmin('POST', '/admin/rbac/roles', body),
          400,
          'VALIDATION_FAILED',
        );
      });

      it('returns 400 for malformed ids, 404 for missing roles and 409 on conflicts', async () => {
        expectError(
          await asAdmin('PUT', '/admin/rbac/roles/not-a-uuid', { name: 'x' }),
          400,
          'VALIDATION_FAILED',
        );
        expectError(
          await asAdmin('PUT', `/admin/rbac/roles/${MISSING}`, { name: 'x' }),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('DELETE', `/admin/rbac/roles/${MISSING}`),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('POST', '/admin/rbac/roles', { name: 'ADMIN' }),
          409,
          'name_taken',
        );
        expectError(
          await asAdmin('DELETE', `/admin/rbac/roles/${h.roleId('admin')}`),
          409,
          'in_use',
        );
        expectError(
          await asAdmin('PUT', `/admin/rbac/roles/${h.roleId('user')}`, {
            name: 'member',
          }),
          409,
          'reserved_role',
        );
      });
    });

    describe('permissions', () => {
      it('creates, updates and deletes a permission', async () => {
        const created = await asAdmin('POST', '/admin/rbac/permissions', {
          name: 'Docs',
          description: SECRET_DESCRIPTION,
          actions: ['Write', ' read'],
        });
        expect(created.statusCode).toBe(201);
        const docs = created.json<Json>();
        expect(docs).toMatchObject({
          name: 'docs',
          actions: ['read', 'write'],
        });

        const updated = await asAdmin(
          'PUT',
          `/admin/rbac/permissions/${String(docs.id)}`,
          { name: 'docs', actions: ['read', 'write', 'archive'] },
        );
        expect(updated.statusCode).toBe(200);
        expect(updated.json()).toMatchObject({
          actions: ['archive', 'read', 'write'],
          description: null,
        });

        expect(
          (
            await asAdmin(
              'DELETE',
              `/admin/rbac/permissions/${String(docs.id)}`,
            )
          ).statusCode,
        ).toBe(204);
      });

      it.each<[string, Json]>([
        [
          'duplicate actions after normalization',
          { name: 'docs', actions: ['read', 'READ'] },
        ],
        ['empty actions', { name: 'docs', actions: [] }],
        ['missing actions', { name: 'docs' }],
        ['invalid action', { name: 'docs', actions: ['re ad'] }],
        [
          'too many actions',
          {
            name: 'docs',
            actions: Array.from({ length: 65 }, (_, i) => `a${i}`),
          },
        ],
      ])('returns 400 for %s', async (_label, body) => {
        expectError(
          await asAdmin('POST', '/admin/rbac/permissions', body),
          400,
          'VALIDATION_FAILED',
        );
      });

      it('returns 404 and 409 on missing or conflicting permissions', async () => {
        expectError(
          await asAdmin('POST', '/admin/rbac/permissions', {
            name: 'users',
            actions: ['read'],
          }),
          409,
          'name_taken',
        );
        expectError(
          await asAdmin('PUT', `/admin/rbac/permissions/${MISSING}`, {
            name: 'x',
            actions: ['a'],
          }),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('DELETE', `/admin/rbac/permissions/${MISSING}`),
          404,
          'not_found',
        );
        expectError(
          await asAdmin(
            'DELETE',
            `/admin/rbac/permissions/${permissionId('users')}`,
          ),
          409,
          'in_use',
        );
        expectError(
          await asAdmin(
            'PUT',
            `/admin/rbac/permissions/${permissionId('users')}`,
            {
              name: 'users',
              actions: ['read', 'update'],
            },
          ),
          409,
          'action_in_use',
        );
      });

      it('refuses to rename rbac away from the last admin and rolls back', async () => {
        const version = h.policyVersion();
        expectError(
          await asAdmin(
            'PUT',
            `/admin/rbac/permissions/${permissionId('rbac')}`,
            {
              name: 'rbac_legacy',
              actions: ['manage'],
            },
          ),
          409,
          'last_admin',
        );
        expect(permissionId('rbac')).not.toBe('');
        expect(h.policyVersion()).toBe(version);
        expect((await asAdmin('GET', '/admin/rbac/roles')).statusCode).toBe(
          200,
        );
      });
    });

    describe('grants', () => {
      let docsId: string;

      beforeEach(async () => {
        const res = await asAdmin('POST', '/admin/rbac/permissions', {
          name: 'docs',
          actions: ['read', 'write'],
        });
        docsId = String(res.json<Json>().id);
      });

      it('creates allActions and explicit grants, updates and deletes them', async () => {
        const all = await asAdmin('POST', '/admin/rbac/grants', {
          roleId: h.roleId('admin'),
          permissionId: docsId,
        });
        expect(all.statusCode).toBe(201);
        expect(Object.keys(all.json<Json>()).sort()).toEqual([
          'actions',
          'allActions',
          'createdAt',
          'id',
          'permissionId',
          'roleId',
          'updatedAt',
        ]);
        expect(all.json()).toMatchObject({ allActions: true, actions: [] });

        const explicit = await asAdmin('POST', '/admin/rbac/grants', {
          roleId: h.roleId('user'),
          permissionId: docsId,
          actions: ['READ'],
        });
        expect(explicit.json()).toMatchObject({
          allActions: false,
          actions: ['read'],
        });

        const id = String(explicit.json<Json>().id);
        const updated = await asAdmin('PUT', `/admin/rbac/grants/${id}`, {
          actions: ['read', 'write'],
        });
        expect(updated.statusCode).toBe(200);
        expect(updated.json()).toMatchObject({ actions: ['read', 'write'] });

        const listed = (await asAdmin('GET', '/admin/rbac/grants')).json<
          Json[]
        >();
        expect(listed.find((g) => g.id === id)).toMatchObject({
          actions: ['read', 'write'],
        });
        expect(
          (await asAdmin('DELETE', `/admin/rbac/grants/${id}`)).statusCode,
        ).toBe(204);
      });

      it('turns an explicit grant into allActions with an empty action list', async () => {
        const res = await asAdmin(
          'PUT',
          `/admin/rbac/grants/${grantId('user', 'users')}`,
          { actions: [] },
        );
        expect(res.statusCode).toBe(200);
        expect(res.json()).toMatchObject({ allActions: true, actions: [] });
      });

      it('returns 400, 404 and 409 for invalid grants', async () => {
        expectError(
          await asAdmin('POST', '/admin/rbac/grants', {
            roleId: h.roleId('user'),
            permissionId: docsId,
            actions: ['delete'],
          }),
          400,
          'VALIDATION_FAILED',
        );
        expectError(
          await asAdmin('POST', '/admin/rbac/grants', {
            roleId: h.roleId('user'),
            permissionId: docsId,
            actions: ['read', ' read'],
          }),
          400,
          'VALIDATION_FAILED',
        );
        expectError(
          await asAdmin('POST', '/admin/rbac/grants', {
            roleId: 'nope',
            permissionId: docsId,
          }),
          400,
          'VALIDATION_FAILED',
        );
        expectError(
          await asAdmin('POST', '/admin/rbac/grants', {
            roleId: MISSING,
            permissionId: docsId,
          }),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('POST', '/admin/rbac/grants', {
            roleId: h.roleId('user'),
            permissionId: permissionId('users'),
          }),
          409,
          'grant_exists',
        );
        expectError(
          await asAdmin('PUT', `/admin/rbac/grants/${MISSING}`, {
            actions: [],
          }),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('DELETE', `/admin/rbac/grants/${MISSING}`),
          404,
          'not_found',
        );
      });

      it('requires actions on PUT instead of silently widening', async () => {
        expectError(
          await asAdmin(
            'PUT',
            `/admin/rbac/grants/${grantId('user', 'users')}`,
            {},
          ),
          400,
          'VALIDATION_FAILED',
        );
      });

      it('rejects non-canonical uuids in bodies with 400 instead of a database error', async () => {
        const roleId = h.roleId('user');
        for (const lax of [
          `{${roleId}}`,
          roleId.replace(/-/g, ''),
          `urn:uuid:${roleId}`,
        ]) {
          expectError(
            await asAdmin('POST', '/admin/rbac/grants', {
              roleId: lax,
              permissionId: docsId,
            }),
            400,
            'VALIDATION_FAILED',
          );
          expectError(
            await asAdmin('PUT', `/admin/rbac/users/${member.userId}/roles`, {
              roleIds: [lax],
            }),
            400,
            'VALIDATION_FAILED',
          );
        }
        expectError(
          await asAdmin('PUT', `/admin/rbac/users/${member.userId}/roles`, {
            roleIds: [roleId, roleId.toUpperCase()],
          }),
          400,
          'VALIDATION_FAILED',
        );
      });

      it('refuses to narrow the last rbac@manage grant to actions without manage', async () => {
        await asAdmin(
          'PUT',
          `/admin/rbac/permissions/${permissionId('rbac')}`,
          {
            name: 'rbac',
            actions: ['manage', 'audit'],
          },
        );
        expectError(
          await asAdmin(
            'PUT',
            `/admin/rbac/grants/${grantId('admin', 'rbac')}`,
            {
              actions: ['audit'],
            },
          ),
          409,
          'last_admin',
        );
        expect((await asAdmin('GET', '/admin/rbac/roles')).statusCode).toBe(
          200,
        );
      });

      it('refuses to remove the last rbac@manage grant', async () => {
        const id = grantId('admin', 'rbac');
        expectError(
          await asAdmin('DELETE', `/admin/rbac/grants/${id}`),
          409,
          'last_admin',
        );
        expect(h.db.all(RoleGrantEntity).some((g) => g.id === id)).toBe(true);
      });
    });

    describe('user roles', () => {
      it('reads and replaces a user role set without exposing profile data', async () => {
        const read = await asAdmin(
          'GET',
          `/admin/rbac/users/${member.userId}/roles`,
        );
        expect(read.statusCode).toBe(200);
        expect(read.json()).toEqual({
          userId: member.userId,
          roleIds: [h.roleId('user')],
        });

        const roleIds = [h.roleId('admin'), h.roleId('user')].sort();
        const replaced = await asAdmin(
          'PUT',
          `/admin/rbac/users/${member.userId}/roles`,
          { roleIds },
        );
        expect(replaced.statusCode).toBe(200);
        expect(replaced.json()).toEqual({ userId: member.userId, roleIds });
        for (const leak of [
          'member@example.com',
          'passwordHash',
          'access_token',
        ]) {
          expect(replaced.body).not.toContain(leak);
        }
        expect((await as(member, 'GET', '/admin/rbac/roles')).statusCode).toBe(
          200,
        );
      });

      it('clears roles with an empty array and denies afterwards', async () => {
        const res = await asAdmin(
          'PUT',
          `/admin/rbac/users/${member.userId}/roles`,
          { roleIds: [] },
        );
        expect(res.json()).toEqual({ userId: member.userId, roleIds: [] });
        expectError(
          await as(member, 'GET', '/auth/me'),
          403,
          'permission_denied',
        );
      });

      it('returns 400, 404 and 409 for invalid assignments', async () => {
        const url = `/admin/rbac/users/${member.userId}/roles`;
        expectError(
          await asAdmin('PUT', url, {
            roleIds: [h.roleId('user'), h.roleId('user')],
          }),
          400,
          'VALIDATION_FAILED',
        );
        expectError(await asAdmin('PUT', url, {}), 400, 'VALIDATION_FAILED');
        expectError(
          await asAdmin('PUT', url, { roleIds: [MISSING] }),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('GET', `/admin/rbac/users/${MISSING}/roles`),
          404,
          'not_found',
        );
        expectError(
          await asAdmin('PUT', `/admin/rbac/users/${MISSING}/roles`, {
            roleIds: [],
          }),
          404,
          'not_found',
        );
      });

      it('refuses to remove the last admin and leaves state untouched', async () => {
        const version = h.policyVersion();
        const before = h.db.all(UserRoleEntity);
        expectError(
          await asAdmin('PUT', `/admin/rbac/users/${admin.userId}/roles`, {
            roleIds: [h.roleId('user')],
          }),
          409,
          'last_admin',
        );
        expect(h.db.all(UserRoleEntity)).toEqual(before);
        expect(h.policyVersion()).toBe(version);
      });

      it('allows demoting an admin once another active admin exists', async () => {
        h.assignRole(member.userId, h.roleId('admin'));
        const res = await asAdmin(
          'PUT',
          `/admin/rbac/users/${admin.userId}/roles`,
          { roleIds: [] },
        );
        expect(res.statusCode).toBe(200);
        expectError(
          await asAdmin('GET', '/admin/rbac/roles'),
          403,
          'permission_denied',
        );
      });
    });

    describe('access evaluation', () => {
      let docsId: string;

      const createRoleWithGrant = async (name: string, actions?: string[]) => {
        const role = await asAdmin('POST', '/admin/rbac/roles', { name });
        const roleId = String(role.json<Json>().id);
        const grant = await asAdmin('POST', '/admin/rbac/grants', {
          roleId,
          permissionId: docsId,
          ...(actions === undefined ? {} : { actions }),
        });
        expect(grant.statusCode).toBe(201);
        return roleId;
      };

      const assign = (roleIds: string[]) =>
        asAdmin('PUT', `/admin/rbac/users/${member.userId}/roles`, {
          roleIds,
        });

      beforeEach(async () => {
        const res = await asAdmin('POST', '/admin/rbac/permissions', {
          name: 'docs',
          actions: ['read', 'write'],
        });
        docsId = String(res.json<Json>().id);
      });

      it('allows explicit actions only and denies without running the handler', async () => {
        const reader = await createRoleWithGrant('reader', ['read']);
        await assign([reader]);

        expect((await as(member, 'GET', '/docs')).statusCode).toBe(200);
        const denied = await as(member, 'POST', '/docs');
        expectError(denied, 403, 'permission_denied');
        expect(handlerCalls).toEqual(['docs.read']);
      });

      it('unions grants across roles', async () => {
        const reader = await createRoleWithGrant('reader', ['read']);
        const writerRole = await asAdmin('POST', '/admin/rbac/roles', {
          name: 'writer',
        });
        const writer = String(writerRole.json<Json>().id);
        await asAdmin('POST', '/admin/rbac/grants', {
          roleId: writer,
          permissionId: docsId,
          actions: ['write'],
        });
        await assign([reader, writer]);

        expect((await as(member, 'GET', '/docs')).statusCode).toBe(200);
        expect((await as(member, 'POST', '/docs')).statusCode).toBe(201);
      });

      it('extends allActions grants to new actions but not explicit grants', async () => {
        const all = await createRoleWithGrant('docs_owner');
        const reader = await createRoleWithGrant('reader', ['read']);
        expectError(
          await as(admin, 'POST', '/docs/archive'),
          403,
          'permission_denied',
        );
        await asAdmin('PUT', `/admin/rbac/permissions/${docsId}`, {
          name: 'docs',
          actions: ['read', 'write', 'archive'],
        });

        await assign([reader]);
        expectError(
          await as(member, 'POST', '/docs/archive'),
          403,
          'permission_denied',
        );
        await assign([all]);
        expect((await as(member, 'POST', '/docs/archive')).statusCode).toBe(
          201,
        );

        await asAdmin('PUT', `/admin/rbac/permissions/${docsId}`, {
          name: 'docs',
          actions: ['read', 'write'],
        });
        expectError(
          await as(member, 'POST', '/docs/archive'),
          403,
          'permission_denied',
        );
      });
    });

    describe('consistency and availability', () => {
      it('keeps the commit but returns 503 until the snapshot reload succeeds', async () => {
        const store = h.app.get<RbacPolicyStorePort>(RBAC_POLICY_STORE_PORT);
        const spy = jest
          .spyOn(store, 'readPolicy')
          .mockRejectedValue(new Error('Connection terminated unexpectedly'));

        const res = await asAdmin('POST', '/admin/rbac/roles', {
          name: 'editor',
        });
        expectError(res, 503, 'authorization_unavailable');
        expect(h.db.all(RoleEntity).some((r) => r.name === 'editor')).toBe(
          true,
        );
        expectError(
          await as(member, 'GET', '/auth/me'),
          503,
          'authorization_unavailable',
        );
        expectError(
          await asAdmin('GET', '/admin/rbac/roles'),
          503,
          'authorization_unavailable',
        );
        expect(auditEvents()).toContainEqual(
          expect.objectContaining({
            event: 'rbac.snapshot.reload_failed',
            reason: 'store_failure',
          }),
        );

        spy.mockRestore();
        expect((await as(member, 'GET', '/auth/me')).statusCode).toBe(200);
        const roles = (await asAdmin('GET', '/admin/rbac/roles')).json<
          Json[]
        >();
        expect(roles.map((r) => r.name)).toContain('editor');
        expect(auditEvents()).toContainEqual(
          expect.objectContaining({
            event: 'rbac.snapshot.reloaded',
            policyVersion: h.policyVersion(),
          }),
        );
      });

      it('returns 503 without stale fallback when the policy version is unreadable', async () => {
        h.db.clear(RbacPolicyEntity);
        expectError(
          await asAdmin('GET', '/admin/rbac/roles'),
          503,
          'authorization_unavailable',
        );
      });

      it('maps database outages during admin writes and reads to 503', async () => {
        jest
          .spyOn(h.db, 'transaction')
          .mockRejectedValueOnce(
            new Error('Connection terminated unexpectedly'),
          );
        expectError(
          await asAdmin('POST', '/admin/rbac/roles', { name: 'editor' }),
          503,
          'service_unavailable',
        );

        type Repository = ReturnType<InMemoryDataSource['getRepository']>;
        const original = (
          entity: Parameters<InMemoryDataSource['getRepository']>[0],
        ) =>
          InMemoryDataSource.prototype.getRepository.call(
            h.db,
            entity,
          ) as Repository;
        jest.spyOn(h.db, 'getRepository').mockImplementation((entity) => {
          const repository = original(entity);
          return entity === PermissionEntity
            ? {
                ...repository,
                find: () =>
                  Promise.reject(
                    new Error('Connection terminated unexpectedly'),
                  ),
              }
            : repository;
        });
        expectError(
          await asAdmin('GET', '/admin/rbac/permissions'),
          503,
          'service_unavailable',
        );
      });
    });

    it('audits unexpected errors and hides their internals', async () => {
      jest
        .spyOn(h.app.get(RoleAdminService), 'list')
        .mockRejectedValue(new Error('SELECT secret_column FROM internals'));
      const res = await asAdmin('GET', '/admin/rbac/roles');
      expectError(res, 500, 'internal_error');
      expect(res.body).not.toContain('secret_column');
      expect(auditEvents()).toContainEqual(
        expect.objectContaining({
          event: 'rbac.admin.rejected',
          status: 500,
          code: 'internal_error',
          operation: 'rbac.roles.list',
        }),
      );
      expect(h.logs.lines.join('\n')).not.toContain('secret_column');
    });

    describe('audit logging', () => {
      it('records mutations and version bumps without secrets or descriptions', async () => {
        const before = h.policyVersion();
        const res = await asAdmin('POST', '/admin/rbac/roles', {
          name: 'editor',
          description: SECRET_DESCRIPTION,
          password: PASSWORD,
        });
        expect(res.statusCode).toBe(201);
        await asAdmin('POST', '/admin/rbac/roles', {
          name: 'editor',
          description: SECRET_DESCRIPTION,
        });
        await asAdmin('POST', '/admin/rbac/permissions', {
          name: 'Bad Name',
          description: SECRET_DESCRIPTION,
          actions: ['read'],
        });

        const events = auditEvents();
        expect(events).toContainEqual({
          event: 'rbac.admin.mutation',
          requestId: expect.any(String) as string,
          actorUserId: admin.userId,
          operation: 'rbac.roles.create',
          targetType: 'role',
          targetId: String(res.json<Json>().id),
          policyVersion: String(BigInt(before) + 1n),
        });
        expect(events).toContainEqual(
          expect.objectContaining({
            event: 'rbac.policy.version_bumped',
            previousVersion: before,
            policyVersion: String(BigInt(before) + 1n),
          }),
        );
        expect(events).toContainEqual(
          expect.objectContaining({
            event: 'rbac.admin.rejected',
            status: 409,
            code: 'name_taken',
            operation: 'rbac.roles.create',
            actorUserId: admin.userId,
          }),
        );
        expect(events).toContainEqual(
          expect.objectContaining({
            event: 'rbac.admin.rejected',
            status: 400,
            code: 'VALIDATION_FAILED',
          }),
        );

        const all = h.logs.lines.join('\n');
        for (const secret of [
          SECRET_DESCRIPTION,
          PASSWORD,
          admin.cookie,
          'access_token=',
          'passwordHash',
          'admin@example.com',
        ]) {
          expect(all).not.toContain(secret);
        }
      });
    });

    it('documents admin endpoints in OpenAPI with server-side authorization metadata', () => {
      const document = createOpenApiDocument(h.app);
      const roles = document.paths['/admin/rbac/roles'] as Record<
        string,
        Record<string, unknown>
      >;
      expect(roles.get['x-authorization']).toMatchObject({
        operation: 'rbac.roles.list',
        permission: 'rbac@manage',
      });
      expect(roles.post.security).toEqual([{ access_token: [] }]);
      expect(Object.keys(roles.post.responses as object)).toEqual(
        expect.arrayContaining([
          '201',
          '400',
          '401',
          '403',
          '404',
          '409',
          '503',
        ]),
      );
      for (const path of [
        '/admin/rbac/roles/{roleId}',
        '/admin/rbac/permissions',
        '/admin/rbac/permissions/{permissionId}',
        '/admin/rbac/grants',
        '/admin/rbac/grants/{grantId}',
        '/admin/rbac/users/{userId}/roles',
      ]) {
        expect(document.paths[path]).toBeDefined();
      }
      const me = document.paths['/auth/me'] as Record<
        string,
        Record<string, { permission?: string }>
      >;
      expect(me.get['x-authorization'].permission).toBe('users@read');
    });
  });

  describe('bootstrap configuration', () => {
    it('does not assign admin to a pending bootstrap user', async () => {
      await start(
        { RBAC_BOOTSTRAP_ADMIN_USER_ID: MISSING },
        {
          beforeInit: (db) => {
            db.seed(UserEntity, [
              Object.assign(new UserEntity(), {
                id: MISSING,
                email: 'root@example.com',
                passwordHash: 'x',
                status: USER_STATUSES.PENDING,
                createdAt: new Date(),
              }),
            ]);
          },
        },
      );
      expect(h.db.all(UserRoleEntity).some((a) => a.userId === MISSING)).toBe(
        false,
      );
      expect(auditEvents()).toContainEqual(
        expect.objectContaining({ event: 'rbac.bootstrap.admin_missing' }),
      );
    });

    it('assigns admin to the configured user and user to role-less non-pending users', async () => {
      const adminId = MISSING;
      const ids: Record<string, string> = {};
      await start(
        { RBAC_BOOTSTRAP_ADMIN_USER_ID: adminId },
        {
          beforeInit: (db) => {
            const seed = (
              id: string,
              email: string,
              status: UserEntity['status'],
            ) =>
              db.seed(UserEntity, [
                Object.assign(new UserEntity(), {
                  id,
                  email,
                  passwordHash: 'x',
                  status,
                  createdAt: new Date(),
                }),
              ]);
            seed(adminId, 'root@example.com', USER_STATUSES.ACTIVE);
            ids.active = '1b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e11';
            ids.pending = '2b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e12';
            seed(ids.active, 'old@example.com', USER_STATUSES.ACTIVE);
            seed(ids.pending, 'new@example.com', USER_STATUSES.PENDING);
          },
        },
      );
      const assignments = h.db.all(UserRoleEntity);
      expect(assignments).toContainEqual(
        expect.objectContaining({ userId: adminId, roleId: h.roleId('admin') }),
      );
      expect(assignments).toContainEqual(
        expect.objectContaining({
          userId: ids.active,
          roleId: h.roleId('user'),
        }),
      );
      expect(assignments.some((a) => a.userId === ids.pending)).toBe(false);
    });
  });

  describe('readiness before the initial snapshot', () => {
    it('stays not ready and returns 503 until the snapshot loads', async () => {
      let failing = true;
      let real: TypeormRbacPolicyStore | null = null;
      const store: RbacPolicyStorePort = {
        readVersion: () => real!.readVersion(),
        readPolicy: () =>
          failing
            ? Promise.reject(new Error('Connection terminated unexpectedly'))
            : real!.readPolicy(),
        readUserRoleIds: (userId) => real!.readUserRoleIds(userId),
      };
      await start(
        {},
        {
          beforeInit: (db) => {
            real = new TypeormRbacPolicyStore(db as unknown as DataSource);
          },
          providerOverrides: [[RBAC_POLICY_STORE_PORT, store]],
        },
      );
      const health = h.app.get(RbacHealthService);
      await expect(health.isReady()).resolves.toBe(false);
      expectError(
        await as(member, 'GET', '/auth/me'),
        503,
        'authorization_unavailable',
      );

      failing = false;
      await expect(health.isReady()).resolves.toBe(true);
      expect((await as(member, 'GET', '/auth/me')).statusCode).toBe(200);
    });
  });

  describe('registration hook', () => {
    it('assigns the user role in the activation transaction only for active users', async () => {
      await start();
      const res = await h.post('/auth/register', {
        body: { email: 'fresh@example.com', password: PASSWORD },
      });
      expect(res.statusCode).toBe(201);
      const id = String(res.json<Json>().id);
      expect(h.db.all(UserRoleEntity)).toContainEqual(
        expect.objectContaining({ userId: id, roleId: h.roleId('user') }),
      );
      await h.close();

      await start({ REGISTRATION_CONFIRMATION_REQUIRED: 'true' });
      const pending = await h.post('/auth/register', {
        body: { email: 'pending@example.com', password: PASSWORD },
      });
      expect(pending.statusCode).toBe(202);
      const user = h.db
        .all(UserEntity)
        .find((u) => u.email === 'pending@example.com');
      expect(user?.status).toBe(USER_STATUSES.PENDING);
      expect(h.db.all(UserRoleEntity).some((a) => a.userId === user?.id)).toBe(
        false,
      );
      const confirmed = await h.post('/auth/register/confirm', {
        body: {
          attemptId: pending.json<Json>().attemptId,
          code: h.mail.codes.at(-1),
        },
      });
      expect(confirmed.statusCode).toBe(200);
      expect(h.db.all(UserRoleEntity)).toContainEqual(
        expect.objectContaining({ userId: user?.id, roleId: h.roleId('user') }),
      );
    });
  });

  describe('CORS for admin endpoints', () => {
    it('answers preflights for trusted origins only', async () => {
      await start(
        {},
        { cors: buildCorsOptions({ trustedOrigins: TRUSTED_ORIGIN }) },
      );
      const preflight = (origin: string) =>
        h.app.inject({
          method: 'OPTIONS',
          url: `/admin/rbac/roles/${MISSING}`,
          headers: {
            origin,
            'access-control-request-method': 'PUT',
            'access-control-request-headers': 'content-type,x-csrf-protection',
          },
        });
      const trusted = await preflight(TRUSTED_ORIGIN);
      expect(trusted.statusCode).toBe(204);
      expect(trusted.headers['access-control-allow-origin']).toBe(
        TRUSTED_ORIGIN,
      );
      expect(String(trusted.headers['access-control-allow-methods'])).toContain(
        'PUT',
      );
      const untrusted = await preflight('https://evil.test');
      expect(untrusted.headers['access-control-allow-origin']).toBeUndefined();
    });
  });
});
