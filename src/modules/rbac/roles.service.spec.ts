import type { DataSource, EntityManager } from 'typeorm';
import { ROLES } from './rbac.contracts';
import { RoleEntity } from './role.entity';
import { UserRoleEntity } from './user-role.entity';
import { RoleNotFoundError, RolesUnavailableError } from './rbac.errors';
import { RolesService } from './roles.service';

function setupAssignment(role: RoleEntity | null) {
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
    service: new RolesService({} as DataSource),
    manager,
    em: manager as unknown as EntityManager,
    builder,
  };
}

function setupQuery(find: jest.Mock) {
  const dataSource = {
    getRepository: () => ({ find }),
  } as unknown as DataSource;
  return new RolesService(dataSource);
}

const userRole = Object.assign(new RoleEntity(), {
  id: 'role-user',
  name: ROLES.USER,
});

describe('RolesService', () => {
  describe('role assignment', () => {
    it('assignDefaultRole: links the user to the `user` role via the given manager', async () => {
      const { service, manager, em, builder } = setupAssignment(userRole);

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
      const { service, em, builder } = setupAssignment(userRole);

      await service.assignRole(em, 'user-1', ROLES.USER);

      expect(builder.orIgnore).toHaveBeenCalled();
    });

    it('throws RoleNotFoundError when the role is not seeded, without inserting', async () => {
      const { service, em, builder } = setupAssignment(null);

      await expect(
        service.assignDefaultRole(em, 'user-1'),
      ).rejects.toBeInstanceOf(RoleNotFoundError);
      expect(builder.execute).not.toHaveBeenCalled();
    });
  });

  describe('role queries', () => {
    it('returns the role names currently assigned in the database', async () => {
      const find = jest
        .fn()
        .mockResolvedValue([
          { role: { name: 'user' } },
          { role: { name: 'admin' } },
        ]);

      await expect(setupQuery(find).findRoleNames('user-1')).resolves.toEqual([
        'user',
        'admin',
      ]);
      expect(find).toHaveBeenCalledWith({
        where: { userId: 'user-1' },
        relations: { role: true },
      });
    });

    it('maps a database outage to RolesUnavailableError', async () => {
      const find = jest
        .fn()
        .mockRejectedValue(
          Object.assign(new Error('down'), { code: 'ECONNREFUSED' }),
        );
      await expect(setupQuery(find).findRoleNames('user-1')).rejects.toThrow(
        RolesUnavailableError,
      );
    });

    it('rethrows unrelated errors unchanged', async () => {
      const bug = new TypeError('bug');
      await expect(
        setupQuery(jest.fn().mockRejectedValue(bug)).findRoleNames('user-1'),
      ).rejects.toBe(bug);
    });
  });
});
