import { Injectable } from '@nestjs/common';
import { DataSource, In, type EntityManager } from 'typeorm';
import { UserEntity } from '@auth/domain/entities/user.entity';
import type {
  RbacAdminActor,
  ReplaceUserRolesCommand,
} from '@/modules/rbac/application/commands/rbac-admin.command';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import {
  RBAC_TARGETS,
  RbacNotFoundError,
} from '@/modules/rbac/domain/errors/rbac.errors';
import { assertUniqueIds } from '@/modules/rbac/domain/policies/rbac-naming.policy';
import type { UserRolesView } from './rbac-admin.views';
import { RbacMutationService, readRbacStore } from './rbac-mutation.service';

async function assertUserExists(
  manager: Pick<EntityManager, 'findOne'>,
  userId: string,
): Promise<void> {
  const user = await manager.findOne(UserEntity, {
    where: { id: userId },
    select: { id: true },
  });
  if (user === null) {
    throw new RbacNotFoundError(RBAC_TARGETS.USER);
  }
}

@Injectable()
export class UserRoleAdminService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly mutations: RbacMutationService,
  ) {}

  async get(userId: string): Promise<UserRolesView> {
    const rows = await readRbacStore(async () => {
      await assertUserExists(this.dataSource.manager, userId);
      return this.dataSource
        .getRepository(UserRoleEntity)
        .find({ where: { userId }, select: { userId: true, roleId: true } });
    });
    return { userId, roleIds: rows.map((row) => row.roleId).sort() };
  }

  replace(
    actor: RbacAdminActor,
    userId: string,
    command: ReplaceUserRolesCommand,
  ): Promise<UserRolesView> {
    assertUniqueIds(command.roleIds, 'roleIds');
    const roleIds = [...command.roleIds].sort();
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.USER,
      guardManagers: true,
      work: async (manager) => {
        await assertUserExists(manager, userId);
        await this.assertRolesExist(manager, roleIds);
        await manager.delete(UserRoleEntity, { userId });
        if (roleIds.length > 0) {
          await manager.insert(
            UserRoleEntity,
            roleIds.map((roleId) =>
              Object.assign(new UserRoleEntity(), {
                userId,
                roleId,
                assignedAt: new Date(),
              }),
            ),
          );
        }
        return { targetId: userId, value: { userId, roleIds } };
      },
    });
  }

  private async assertRolesExist(
    manager: EntityManager,
    roleIds: readonly string[],
  ): Promise<void> {
    if (roleIds.length === 0) {
      return;
    }
    const found = await manager.count(RoleEntity, {
      where: { id: In([...roleIds]) },
    });
    if (found !== roleIds.length) {
      throw new RbacNotFoundError(RBAC_TARGETS.ROLE);
    }
  }
}
