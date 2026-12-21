import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import type { RbacPolicyStorePort } from '@/modules/rbac/application/ports/rbac-policy-store.port';
import {
  RBAC_POLICY_ROW_ID,
  RbacPolicyEntity,
} from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RolePermissionEntity } from '@/modules/rbac/domain/entities/role-permission.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import type { RbacGrant } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';

@Injectable()
export class TypeormRbacPolicyStore implements RbacPolicyStorePort {
  constructor(private readonly dataSource: DataSource) {}

  async readVersion(): Promise<string> {
    const row = await this.dataSource.getRepository(RbacPolicyEntity).findOne({
      where: { id: RBAC_POLICY_ROW_ID },
      select: { id: true, version: true },
    });
    if (row === null) {
      throw new RbacPolicyUnavailableError('missing_version');
    }
    return String(row.version);
  }

  async readGrants(): Promise<readonly RbacGrant[]> {
    const rows = await this.dataSource
      .getRepository(RolePermissionEntity)
      .find({
        select: { roleId: true, permission: true, action: true },
      });
    return rows.map(({ roleId, permission, action }) => ({
      roleId,
      permission,
      action,
    }));
  }

  async readUserRoleIds(userId: string): Promise<readonly string[]> {
    const rows = await this.dataSource.getRepository(UserRoleEntity).find({
      where: { userId },
      select: { userId: true, roleId: true },
    });
    return rows.map((row) => row.roleId);
  }
}
