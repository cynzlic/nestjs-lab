import { QueryFailedError } from 'typeorm';
import { USER_STATUSES } from '@auth/domain/entities/user.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import {
  RbacConflictError,
  RbacNotFoundError,
  RbacPolicyUnavailableError,
  RbacStoreUnavailableError,
  RbacValidationError,
} from '@/modules/rbac/domain/errors/rbac.errors';
import {
  actorFor,
  createRbacFixture,
  seedUser,
} from '@/modules/rbac/testing/rbac-admin.fixture';
import { translateRbacStoreError } from './rbac-mutation.service';

const MISSING = '0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10';

async function setup() {
  const env: Record<string, unknown> = {};
  const f = createRbacFixture(env);
  const adminId = seedUser(f.db);
  env.RBAC_BOOTSTRAP_ADMIN_USER_ID = adminId;
  const memberId = seedUser(f.db);
  await f.bootstrap.bootstrap();
  f.audit.record.mockClear();
  const permissionId = (name: string) =>
    f.db.all(PermissionEntity).find((p) => p.name === name)?.id ?? '';
  const grantId = (role: string, permission: string) =>
    f.db
      .all(RoleGrantEntity)
      .find(
        (g) =>
          g.roleId === f.roleId(role) &&
          g.permissionId === permissionId(permission),
      )?.id ?? '';
  return {
    ...f,
    adminId,
    memberId,
    actor: actorFor(adminId),
    permissionId,
    grantId,
  };
}

describe('RBAC admin services', () => {
  describe('roles', () => {
    it('lists, creates, updates and deletes roles with normalization and version bumps', async () => {
      const f = await setup();
      const created = await f.roles.create(f.actor, {
        name: '  Editor ',
        description: '   ',
      });
      expect(created).toMatchObject({ name: 'editor', description: null });
      expect(f.version()).toBe('3');
      expect(f.audit.record).toHaveBeenCalledWith(
        'rbac.admin.mutation',
        expect.objectContaining({
          operation: 'rbac.test',
          targetType: 'role',
          targetId: created.id,
          policyVersion: '3',
        }),
      );
      expect(f.audit.record).toHaveBeenCalledWith(
        'rbac.policy.version_bumped',
        expect.objectContaining({ previousVersion: '2', policyVersion: '3' }),
      );

      const updated = await f.roles.update(f.actor, created.id, {
        name: 'writer',
        description: ' Writes ',
      });
      expect(updated).toMatchObject({ name: 'writer', description: 'Writes' });
      expect((await f.roles.list()).map((r) => r.name)).toEqual([
        'admin',
        'user',
        'writer',
      ]);
      await f.roles.remove(f.actor, created.id);
      expect((await f.roles.list()).map((r) => r.name)).toEqual([
        'admin',
        'user',
      ]);
    });

    it('rejects invalid names, duplicates, reserved roles, missing and used roles', async () => {
      const f = await setup();
      expect(() => f.roles.create(f.actor, { name: '9bad' })).toThrow(
        RbacValidationError,
      );
      await expect(
        f.roles.create(f.actor, { name: 'ADMIN' }),
      ).rejects.toMatchObject({ code: 'name_taken' });
      await expect(
        f.roles.update(f.actor, f.roleId('admin'), { name: 'user' }),
      ).rejects.toMatchObject({ code: 'name_taken' });
      await expect(
        f.roles.update(f.actor, f.roleId('user'), { name: 'member' }),
      ).rejects.toMatchObject({ code: 'reserved_role' });
      await expect(
        f.roles.remove(f.actor, f.roleId('user')),
      ).rejects.toMatchObject({ code: 'reserved_role' });
      await expect(
        f.roles.remove(f.actor, f.roleId('admin')),
      ).rejects.toMatchObject({ code: 'in_use' });
      await expect(
        f.roles.update(f.actor, MISSING, { name: 'x' }),
      ).rejects.toBeInstanceOf(RbacNotFoundError);
      await expect(f.roles.remove(f.actor, MISSING)).rejects.toBeInstanceOf(
        RbacNotFoundError,
      );
      expect(f.version()).toBe('2');
    });
  });

  describe('permissions', () => {
    it('creates, lists, widens, narrows and deletes permissions', async () => {
      const f = await setup();
      const docs = await f.permissions.create(f.actor, {
        name: 'Docs',
        actions: ['Write', ' read '],
      });
      expect(docs).toMatchObject({ name: 'docs', actions: ['read', 'write'] });
      const listed = await f.permissions.list();
      expect(listed.map((p) => p.name)).toEqual(['docs', 'rbac', 'users']);

      const widened = await f.permissions.update(f.actor, docs.id, {
        name: 'docs',
        description: 'Documents',
        actions: ['read', 'write', 'archive'],
      });
      expect(widened.actions).toEqual(['archive', 'read', 'write']);

      await f.grants.create(f.actor, {
        roleId: f.roleId('user'),
        permissionId: docs.id,
        actions: ['read'],
      });
      await expect(
        f.permissions.update(f.actor, docs.id, {
          name: 'docs',
          actions: ['write'],
        }),
      ).rejects.toMatchObject({ code: 'action_in_use' });
      const narrowed = await f.permissions.update(f.actor, docs.id, {
        name: 'docs',
        actions: ['read'],
      });
      expect(narrowed.actions).toEqual(['read']);
      await expect(
        f.permissions.remove(f.actor, docs.id),
      ).rejects.toMatchObject({ code: 'in_use' });
      await f.grants.remove(f.actor, f.grantId('user', 'docs'));
      await f.permissions.remove(f.actor, docs.id);
      expect((await f.permissions.list()).map((p) => p.name)).toEqual([
        'rbac',
        'users',
      ]);
    });

    it('rejects invalid input, duplicates and missing permissions', async () => {
      const f = await setup();
      expect(() =>
        f.permissions.create(f.actor, {
          name: 'docs',
          actions: ['read', 'READ'],
        }),
      ).toThrow(RbacValidationError);
      expect(() =>
        f.permissions.create(f.actor, { name: 'docs', actions: [] }),
      ).toThrow(RbacValidationError);
      expect(() =>
        f.permissions.create(f.actor, {
          name: 'docs',
          actions: ['read'],
          description: 'x'.repeat(501),
        }),
      ).toThrow(RbacValidationError);
      await expect(
        f.permissions.create(f.actor, { name: 'users', actions: ['read'] }),
      ).rejects.toMatchObject({ code: 'name_taken' });
      await expect(
        f.permissions.update(f.actor, MISSING, { name: 'x', actions: ['a'] }),
      ).rejects.toBeInstanceOf(RbacNotFoundError);
      await expect(
        f.permissions.remove(f.actor, MISSING),
      ).rejects.toBeInstanceOf(RbacNotFoundError);
    });

    it('rolls back a rename that would strip the last rbac@manage holder', async () => {
      const f = await setup();
      await expect(
        f.permissions.update(f.actor, f.permissionId('rbac'), {
          name: 'rbac_old',
          actions: ['manage'],
        }),
      ).rejects.toMatchObject({ code: 'last_admin' });
      expect(f.permissionId('rbac')).not.toBe('');
      expect(f.version()).toBe('2');
    });
  });

  describe('grants', () => {
    it('creates allActions and explicit grants, updates and deletes them', async () => {
      const f = await setup();
      const role = await f.roles.create(f.actor, { name: 'auditor' });
      const all = await f.grants.create(f.actor, {
        roleId: role.id,
        permissionId: f.permissionId('users'),
      });
      expect(all).toMatchObject({ allActions: true, actions: [] });
      const explicit = await f.grants.update(f.actor, all.id, {
        actions: ['list', 'READ'],
      });
      expect(explicit).toMatchObject({
        allActions: false,
        actions: ['list', 'read'],
      });
      const listed = await f.grants.list();
      expect(listed.find((g) => g.id === all.id)?.actions).toEqual([
        'list',
        'read',
      ]);
      const widened = await f.grants.update(f.actor, all.id, { actions: [] });
      expect(widened.allActions).toBe(true);
      await f.grants.remove(f.actor, all.id);
      expect((await f.grants.list()).some((g) => g.id === all.id)).toBe(false);
    });

    it('rejects missing targets, duplicates and undeclared actions', async () => {
      const f = await setup();
      const users = f.permissionId('users');
      await expect(
        f.grants.create(f.actor, { roleId: MISSING, permissionId: users }),
      ).rejects.toMatchObject({ target: 'role' });
      await expect(
        f.grants.create(f.actor, {
          roleId: f.roleId('user'),
          permissionId: MISSING,
        }),
      ).rejects.toMatchObject({ target: 'permission' });
      await expect(
        f.grants.create(f.actor, {
          roleId: f.roleId('user'),
          permissionId: users,
        }),
      ).rejects.toMatchObject({ code: 'grant_exists' });
      const role = await f.roles.create(f.actor, { name: 'auditor' });
      await expect(
        f.grants.create(f.actor, {
          roleId: role.id,
          permissionId: users,
          actions: ['purge'],
        }),
      ).rejects.toBeInstanceOf(RbacValidationError);
      expect(() =>
        f.grants.create(f.actor, {
          roleId: role.id,
          permissionId: users,
          actions: ['read', 'read'],
        }),
      ).toThrow(RbacValidationError);
      await expect(
        f.grants.update(f.actor, MISSING, { actions: [] }),
      ).rejects.toBeInstanceOf(RbacNotFoundError);
      await expect(f.grants.remove(f.actor, MISSING)).rejects.toBeInstanceOf(
        RbacNotFoundError,
      );
    });

    it('refuses to narrow the last rbac@manage grant to actions without manage', async () => {
      const f = await setup();
      await f.permissions.update(f.actor, f.permissionId('rbac'), {
        name: 'rbac',
        actions: ['manage', 'audit'],
      });
      const version = f.version();
      await expect(
        f.grants.update(f.actor, f.grantId('admin', 'rbac'), {
          actions: ['audit'],
        }),
      ).rejects.toMatchObject({ code: 'last_admin' });
      expect(f.version()).toBe(version);
    });

    it('refuses to delete the last rbac@manage grant and rolls back', async () => {
      const f = await setup();
      const grantId = f.grantId('admin', 'rbac');
      await expect(f.grants.remove(f.actor, grantId)).rejects.toMatchObject({
        code: 'last_admin',
      });
      expect(f.db.all(RoleGrantEntity).some((g) => g.id === grantId)).toBe(
        true,
      );
      expect(f.version()).toBe('2');
    });
  });

  describe('user roles', () => {
    it('reads and replaces user roles', async () => {
      const f = await setup();
      await expect(f.userRoles.get(f.memberId)).resolves.toEqual({
        userId: f.memberId,
        roleIds: [f.roleId('user')],
      });
      const both = [f.roleId('user'), f.roleId('admin')].sort();
      await expect(
        f.userRoles.replace(f.actor, f.memberId, { roleIds: both }),
      ).resolves.toEqual({ userId: f.memberId, roleIds: both });
      await f.userRoles.replace(f.actor, f.adminId, { roleIds: [] });
      await expect(f.userRoles.get(f.adminId)).resolves.toEqual({
        userId: f.adminId,
        roleIds: [],
      });
    });

    it('rejects missing users and roles, duplicates and last-admin removal', async () => {
      const f = await setup();
      await expect(f.userRoles.get(MISSING)).rejects.toBeInstanceOf(
        RbacNotFoundError,
      );
      await expect(
        f.userRoles.replace(f.actor, MISSING, { roleIds: [] }),
      ).rejects.toMatchObject({ target: 'user' });
      await expect(
        f.userRoles.replace(f.actor, f.memberId, { roleIds: [MISSING] }),
      ).rejects.toMatchObject({ target: 'role' });
      expect(() =>
        f.userRoles.replace(f.actor, f.memberId, {
          roleIds: [f.roleId('user'), f.roleId('user')],
        }),
      ).toThrow(RbacValidationError);
      await expect(
        f.userRoles.replace(f.actor, f.adminId, {
          roleIds: [f.roleId('user')],
        }),
      ).rejects.toBeInstanceOf(RbacConflictError);
      expect(
        f.db
          .all(UserRoleEntity)
          .some(
            (a) => a.userId === f.adminId && a.roleId === f.roleId('admin'),
          ),
      ).toBe(true);
      expect(f.version()).toBe('2');
    });

    it('does not count inactive users as remaining managers', async () => {
      const f = await setup();
      const blocked = seedUser(f.db, USER_STATUSES.BLOCKED);
      f.db.seed(UserRoleEntity, [
        Object.assign(new UserRoleEntity(), {
          userId: blocked,
          roleId: f.roleId('admin'),
          assignedAt: new Date(),
        }),
      ]);
      await expect(
        f.userRoles.replace(f.actor, f.adminId, { roleIds: [] }),
      ).rejects.toMatchObject({ code: 'last_admin' });
    });
  });

  describe('consistency', () => {
    it('keeps the committed change but reports 503 when the snapshot reload fails', async () => {
      const f = await setup();
      f.current.mockRejectedValueOnce(
        new RbacPolicyUnavailableError('store_failure'),
      );
      await expect(
        f.roles.create(f.actor, { name: 'editor' }),
      ).rejects.toBeInstanceOf(RbacPolicyUnavailableError);
      expect(f.roleId('editor')).not.toBe('');
      expect(f.version()).toBe('3');
    });

    it('maps database outages to service unavailable on writes and reads', async () => {
      const f = await setup();
      f.db.failNext(new Error('Connection terminated unexpectedly'));
      await expect(
        f.roles.create(f.actor, { name: 'editor' }),
      ).rejects.toBeInstanceOf(RbacStoreUnavailableError);
      f.db.failNext(new Error('Connection terminated unexpectedly'));
      await expect(f.roles.list()).rejects.toBeInstanceOf(
        RbacStoreUnavailableError,
      );
    });

    it('translates constraint violations to conflicts and passes other errors through', () => {
      const violation = (code: string) =>
        new QueryFailedError('INSERT', [], { code } as unknown as Error);
      expect(translateRbacStoreError(violation('23505'))).toMatchObject({
        code: 'constraint_conflict',
      });
      expect(translateRbacStoreError(violation('23503'))).toMatchObject({
        code: 'constraint_conflict',
      });
      expect(translateRbacStoreError(violation('23001'))).toMatchObject({
        code: 'constraint_conflict',
      });
      expect(translateRbacStoreError(violation('22P02'))).toBeInstanceOf(
        RbacValidationError,
      );
      expect(translateRbacStoreError(violation('22001'))).toBeInstanceOf(
        RbacValidationError,
      );
      const other = violation('42P01');
      expect(translateRbacStoreError(other)).toBe(other);
      expect(translateRbacStoreError('boom')).toBeInstanceOf(
        RbacStoreUnavailableError,
      );
    });

    it('fails closed when the policy row is missing', async () => {
      const f = await setup();
      f.db.clear(RbacPolicyEntity);
      await expect(
        f.roles.create(f.actor, { name: 'x' }),
      ).rejects.toMatchObject({ reason: 'missing_version' });
    });
  });
});
