import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { isDatabaseUnavailableError } from '@/core/database/database-availability';
import type { RoleName } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';

@Injectable()
export class RoleQueryService {
  constructor(private readonly dataSource: DataSource) {}

  async findRoleNames(userId: string): Promise<RoleName[]> {
    try {
      const assignments = await this.dataSource
        .getRepository(UserRoleEntity)
        .find({ where: { userId }, relations: { role: true } });
      return assignments.map((assignment) => assignment.role.name);
    } catch (error) {
      if (isDatabaseUnavailableError(error)) {
        throw new ServiceUnavailableException({
          code: 'service_unavailable',
          message:
            'The service is temporarily unavailable. Please retry later.',
        });
      }
      throw error;
    }
  }
}
