import type { DataSource } from 'typeorm';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RolePermissionEntity } from '@/modules/rbac/domain/entities/role-permission.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { TypeormRbacPolicyStore } from './typeorm-rbac-policy.store';

describe('TypeormRbacPolicyStore', () => {
  const findOne = jest.fn();
  const find = jest.fn();
  const getRepository = jest.fn(() => ({ findOne, find }));
  const store = new TypeormRbacPolicyStore({
    getRepository,
  } as unknown as DataSource);

  beforeEach(() => {
    findOne.mockReset();
    find.mockReset();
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

  it('reads grants as plain pairs', async () => {
    find.mockResolvedValue([
      { roleId: 'r1', permission: 'profile', action: 'read', role: {} },
    ]);
    await expect(store.readGrants()).resolves.toEqual([
      { roleId: 'r1', permission: 'profile', action: 'read' },
    ]);
    expect(getRepository).toHaveBeenCalledWith(RolePermissionEntity);
  });

  it('reads only role ids for a user', async () => {
    find.mockResolvedValue([{ userId: 'u1', roleId: 'r1' }]);
    await expect(store.readUserRoleIds('u1')).resolves.toEqual(['r1']);
    expect(getRepository).toHaveBeenCalledWith(UserRoleEntity);
    expect(find).toHaveBeenCalledWith({
      where: { userId: 'u1' },
      select: { userId: true, roleId: true },
    });
  });
});
