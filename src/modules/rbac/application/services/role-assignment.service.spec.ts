import type { EntityManager } from 'typeorm';
import { RoleEntity, ROLES } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RoleNotFoundError } from '@/modules/rbac/domain/errors/rbac.errors';
import { RoleAssignmentService } from './role-assignment.service';

function setup(role: RoleEntity | null) {
  const builder = {
    insert: jest.fn().mockReturnThis(),
    into: jest.fn().mockReturnThis(),
    values: jest.fn().mockReturnThis(),
    orIgnore: jest.fn().mockReturnThis(),
    execute: jest.fn(() => Promise.resolve()),
  };
  const manager = {
    findOne: jest.fn(() => Promise.resolve(role)),
    createQueryBuilder: jest.fn(() => builder),
  };
  return {
    service: new RoleAssignmentService(),
    manager,
    em: manager as unknown as EntityManager,
    builder,
  };
}

const userRole = Object.assign(new RoleEntity(), {
  id: 'role-user',
  name: ROLES.USER,
});

describe('RoleAssignmentService', () => {
  it('assignDefaultRole: links the user to the `user` role via the given manager', async () => {
    const { service, manager, em, builder } = setup(userRole);

    await service.assignDefaultRole(em, 'user-1');

    expect(manager.findOne).toHaveBeenCalledWith(RoleEntity, {
      where: { name: 'user' },
    });
    expect(builder.into).toHaveBeenCalledWith(UserRoleEntity);
    expect(builder.values).toHaveBeenCalledWith({
      userId: 'user-1',
      roleId: 'role-user',
    });
    expect(builder.execute).toHaveBeenCalledTimes(1);
  });

  it('is idempotent: duplicate assignment is ignored instead of failing the transaction', async () => {
    const { service, em, builder } = setup(userRole);

    await service.assignRole(em, 'user-1', ROLES.USER);

    expect(builder.orIgnore).toHaveBeenCalled();
  });

  it('throws RoleNotFoundError when the role is not seeded, without inserting', async () => {
    const { service, em, builder } = setup(null);

    await expect(
      service.assignDefaultRole(em, 'user-1'),
    ).rejects.toBeInstanceOf(RoleNotFoundError);
    expect(builder.execute).not.toHaveBeenCalled();
  });
});
