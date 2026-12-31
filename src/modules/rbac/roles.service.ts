import { Injectable, Logger } from '@nestjs/common';
import { DataSource, type EntityManager } from 'typeorm';
import { isDatabaseUnavailableError } from '@/core/database/database-availability';
import { DEFAULT_ROLE, type RoleName } from './rbac.contracts';
import { RoleEntity } from './role.entity';
import { UserRoleEntity } from './user-role.entity';
import { RoleNotFoundError, RolesUnavailableError } from './rbac.errors';

@Injectable()
export class RolesService {
  private readonly logger = new Logger(RolesService.name);

  constructor(private readonly dataSource: DataSource) {}

  async findRoleNames(userId: string): Promise<RoleName[]> {
    try {
      const assignments = await this.dataSource
        .getRepository(UserRoleEntity)
        .find({ where: { userId }, relations: { role: true } });
      return assignments.map((assignment) => assignment.role.name);
    } catch (error) {
      if (isDatabaseUnavailableError(error)) {
        throw new RolesUnavailableError();
      }
      throw error;
    }
  }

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
