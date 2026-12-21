import { USER_STATUSES } from '@auth/domain/entities/user.entity';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import {
  createRbacFixture,
  seedUser,
} from '@/modules/rbac/testing/rbac-admin.fixture';

describe('RbacBootstrapService', () => {
  it('seeds permissions, roles and grants once and assigns default roles', async () => {
    const env: Record<string, unknown> = {};
    const f = createRbacFixture(env);
    const adminId = seedUser(f.db);
    env.RBAC_BOOTSTRAP_ADMIN_USER_ID = adminId;
    const plain = seedUser(f.db);
    const pending = seedUser(f.db, USER_STATUSES.PENDING);
    const blocked = seedUser(f.db, USER_STATUSES.BLOCKED);

    const result = await f.bootstrap.bootstrap();

    expect(result).toEqual({
      seeded: true,
      policyVersion: '2',
      adminAssigned: true,
      defaultRoleAssignments: 2,
    });
    const permissions = f.db
      .all(PermissionEntity)
      .map((p) => p.name)
      .sort();
    expect(permissions).toEqual(['rbac', 'users']);
    const users = f.db.all(PermissionEntity).find((p) => p.name === 'users');
    expect(
      f.db
        .all(PermissionActionEntity)
        .filter((a) => a.permissionId === users?.id)
        .map((a) => a.action)
        .sort(),
    ).toEqual([
      'delete',
      'delete_any',
      'list',
      'read',
      'read_any',
      'update',
      'update_any',
    ]);
    const userGrant = f.db
      .all(RoleGrantEntity)
      .find((g) => g.roleId === f.roleId('user'));
    expect(userGrant?.allActions).toBe(false);
    expect(
      f.db
        .all(RoleGrantActionEntity)
        .filter((a) => a.grantId === userGrant?.id)
        .map((a) => a.action)
        .sort(),
    ).toEqual(['delete', 'read', 'update']);
    const assignments = f.db.all(UserRoleEntity);
    expect(assignments).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ userId: adminId, roleId: f.roleId('admin') }),
        expect.objectContaining({ userId: plain, roleId: f.roleId('user') }),
        expect.objectContaining({ userId: blocked, roleId: f.roleId('user') }),
      ]),
    );
    expect(assignments.some((a) => a.userId === pending)).toBe(false);
    expect(assignments.filter((a) => a.userId === adminId)).toHaveLength(1);
    expect(f.audit.record).toHaveBeenCalledWith('rbac.bootstrap.completed', {
      policyVersion: '2',
      assignedUsers: 2,
    });

    const again = await f.bootstrap.bootstrap();
    expect(again.seeded).toBe(false);
    expect(f.version()).toBe('2');
    expect(f.db.all(UserRoleEntity)).toHaveLength(assignments.length);
  });

  it('reuses existing roles and skips a missing bootstrap admin', async () => {
    const f = createRbacFixture({
      RBAC_BOOTSTRAP_ADMIN_USER_ID: '0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10',
    });
    await f.bootstrap.bootstrap();
    const userRole = f.roleId('user');
    f.db.clear(RoleGrantActionEntity);
    f.db.clear(RoleGrantEntity);
    f.db.clear(PermissionActionEntity);
    f.db.clear(PermissionEntity);

    const result = await f.bootstrap.bootstrap();

    expect(result.adminAssigned).toBe(false);
    expect(f.roleId('user')).toBe(userRole);
    expect(f.audit.record).toHaveBeenCalledWith('rbac.bootstrap.admin_missing');
  });

  it.each([USER_STATUSES.PENDING, USER_STATUSES.BLOCKED])(
    'does not make a %s bootstrap admin an admin',
    async (status) => {
      const env: Record<string, unknown> = {};
      const f = createRbacFixture(env);
      const candidate = seedUser(f.db, status);
      env.RBAC_BOOTSTRAP_ADMIN_USER_ID = candidate;

      const result = await f.bootstrap.bootstrap();

      expect(result.adminAssigned).toBe(false);
      expect(
        f.db
          .all(UserRoleEntity)
          .some(
            (a) => a.userId === candidate && a.roleId === f.roleId('admin'),
          ),
      ).toBe(false);
      expect(f.audit.record).toHaveBeenCalledWith(
        'rbac.bootstrap.admin_missing',
      );
    },
  );

  it('warms the snapshot on application bootstrap and tolerates its failure', async () => {
    const f = createRbacFixture();
    f.current.mockRejectedValueOnce(new Error('down'));
    await expect(f.bootstrap.onApplicationBootstrap()).resolves.toBeUndefined();
    expect(f.current).toHaveBeenCalled();
  });

  it('fails closed and writes nothing when the policy row is missing', async () => {
    const f = createRbacFixture();
    f.db.clear(RbacPolicyEntity);
    await expect(f.bootstrap.bootstrap()).rejects.toMatchObject({
      reason: 'missing_version',
    });
    expect(f.db.all(PermissionEntity)).toHaveLength(0);
  });
});
