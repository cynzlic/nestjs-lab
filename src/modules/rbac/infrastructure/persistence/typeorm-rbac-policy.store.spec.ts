import type { DataSource } from 'typeorm';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { TypeormRbacPolicyStore } from './typeorm-rbac-policy.store';

describe('TypeormRbacPolicyStore', () => {
  const findOne = jest.fn();
  const rows = new Map<unknown, unknown[]>();
  const getRepository = jest.fn((entity: unknown) => ({
    findOne,
    find: jest.fn(() => Promise.resolve(rows.get(entity) ?? [])),
  }));
  const store = new TypeormRbacPolicyStore({
    getRepository,
  } as unknown as DataSource);

  beforeEach(() => {
    findOne.mockReset();
    rows.clear();
    getRepository.mockClear();
  });

  it('reads the singleton policy version as a string', async () => {
    findOne.mockResolvedValue({ id: 1, version: 42 });
    await expect(store.readVersion()).resolves.toBe('42');
    expect(getRepository).toHaveBeenCalledWith(RbacPolicyEntity);
  });

  it('fails closed when the policy row is missing', async () => {
    findOne.mockResolvedValue(null);
    await expect(store.readVersion()).rejects.toMatchObject({
      reason: 'missing_version',
    });
  });

  it('assembles roles, permissions and grants with their actions', async () => {
    rows.set(RoleEntity, [{ id: 'r1' }]);
    rows.set(PermissionEntity, [
      { id: 'p1', name: 'users' },
      { id: 'p2', name: 'docs' },
    ]);
    rows.set(PermissionActionEntity, [
      { permissionId: 'p1', action: 'read' },
      { permissionId: 'p1', action: 'delete' },
    ]);
    rows.set(RoleGrantEntity, [
      { id: 'g1', roleId: 'r1', permissionId: 'p1', allActions: false },
      { id: 'g2', roleId: 'r1', permissionId: 'p2', allActions: true },
    ]);
    rows.set(RoleGrantActionEntity, [{ grantId: 'g1', action: 'read' }]);

    await expect(store.readPolicy()).resolves.toEqual({
      roleIds: ['r1'],
      permissions: [
        { id: 'p1', name: 'users', actions: ['read', 'delete'] },
        { id: 'p2', name: 'docs', actions: [] },
      ],
      grants: [
        {
          roleId: 'r1',
          permissionId: 'p1',
          allActions: false,
          actions: ['read'],
        },
        { roleId: 'r1', permissionId: 'p2', allActions: true, actions: [] },
      ],
    });
  });

  it('reads only role ids for a user', async () => {
    rows.set(UserRoleEntity, [{ userId: 'u1', roleId: 'r1' }]);
    await expect(store.readUserRoleIds('u1')).resolves.toEqual(['r1']);
    expect(getRepository).toHaveBeenCalledWith(UserRoleEntity);
  });
});
