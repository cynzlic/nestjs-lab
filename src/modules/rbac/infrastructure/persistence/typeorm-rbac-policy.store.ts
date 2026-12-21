import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import type { RbacPolicyStorePort } from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import {
  RBAC_POLICY_ROW_ID,
  RbacPolicyEntity,
} from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import type { RbacPolicyData } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';

function groupBy<T>(rows: readonly T[], key: (row: T) => string) {
  const groups = new Map<string, T[]>();
  for (const row of rows) {
    const bucket = groups.get(key(row)) ?? [];
    bucket.push(row);
    groups.set(key(row), bucket);
  }
  return groups;
}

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

  async readPolicy(): Promise<RbacPolicyData> {
    const roles = await this.dataSource
      .getRepository(RoleEntity)
      .find({ select: { id: true } });
    const permissions = await this.dataSource
      .getRepository(PermissionEntity)
      .find({ select: { id: true, name: true } });
    const permissionActions = await this.dataSource
      .getRepository(PermissionActionEntity)
      .find({ select: { permissionId: true, action: true } });
    const grants = await this.dataSource.getRepository(RoleGrantEntity).find({
      select: { id: true, roleId: true, permissionId: true, allActions: true },
    });
    const grantActions = await this.dataSource
      .getRepository(RoleGrantActionEntity)
      .find({ select: { grantId: true, action: true } });

    const actionsByPermission = groupBy(
      permissionActions,
      (row) => row.permissionId,
    );
    const actionsByGrant = groupBy(grantActions, (row) => row.grantId);
    return {
      roleIds: roles.map((role) => role.id),
      permissions: permissions.map(({ id, name }) => ({
        id,
        name,
        actions: (actionsByPermission.get(id) ?? []).map((row) => row.action),
      })),
      grants: grants.map(({ id, roleId, permissionId, allActions }) => ({
        roleId,
        permissionId,
        allActions,
        actions: (actionsByGrant.get(id) ?? []).map((row) => row.action),
      })),
    };
  }

  async readUserRoleIds(userId: string): Promise<readonly string[]> {
    const rows = await this.dataSource.getRepository(UserRoleEntity).find({
      where: { userId },
      select: { userId: true, roleId: true },
    });
    return rows.map((row) => row.roleId);
  }
}
