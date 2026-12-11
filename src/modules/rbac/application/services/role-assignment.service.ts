import { Injectable, Logger } from '@nestjs/common';
import type { EntityManager } from 'typeorm';
import {
  DEFAULT_ROLE,
  RoleEntity,
  type RoleName,
} from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RoleNotFoundError } from '@/modules/rbac/domain/errors/rbac.errors';

@Injectable()
export class RoleAssignmentService {
  private readonly logger = new Logger(RoleAssignmentService.name);

  async assignRole(
    manager: EntityManager,
    userId: string,
    roleName: RoleName,
  ): Promise<void> {
    const role = await manager.findOne(RoleEntity, {
      where: { name: roleName },
    });
    if (!role) {
      throw new RoleNotFoundError(roleName);
    }

    await manager
      .createQueryBuilder()
      .insert()
      .into(UserRoleEntity)
      .values({ userId, roleId: role.id })
      .orIgnore()
      .execute();

    this.logger.log(`rbac.role_assigned userId=${userId} role=${roleName}`);
  }

  assignDefaultRole(manager: EntityManager, userId: string): Promise<void> {
    return this.assignRole(manager, userId, DEFAULT_ROLE);
  }
}
