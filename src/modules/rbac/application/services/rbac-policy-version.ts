import { In, type EntityManager } from 'typeorm';
import { USER_STATUSES, UserEntity } from '@auth/domain/entities/user.entity';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import {
  RBAC_POLICY_ROW_ID,
  RbacPolicyEntity,
} from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import { RBAC_MANAGE } from '@/modules/rbac/domain/policies/permission.policy';
import { isPolicyVersion } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';

export async function lockPolicyVersion(
  manager: EntityManager,
): Promise<string> {
  const row = await manager.findOne(RbacPolicyEntity, {
    where: { id: RBAC_POLICY_ROW_ID },
    lock: { mode: 'pessimistic_write' },
  });
  const version = row === null ? undefined : String(row.version);
  if (!isPolicyVersion(version)) {
    throw new RbacPolicyUnavailableError('missing_version');
  }
  return version;
}

export async function bumpPolicyVersion(
  manager: EntityManager,
  previous: string,
): Promise<string> {
  const next = (BigInt(previous) + 1n).toString();
  await manager.update(
    RbacPolicyEntity,
    { id: RBAC_POLICY_ROW_ID },
    { version: next },
  );
  return next;
}

async function managerRoleIds(manager: EntityManager): Promise<string[]> {
  const permission = await manager.findOne(PermissionEntity, {
    where: { name: RBAC_MANAGE.permission },
  });
  if (permission === null) {
    return [];
  }
  const declared = await manager.findOne(PermissionActionEntity, {
    where: { permissionId: permission.id, action: RBAC_MANAGE.action },
  });
  if (declared === null) {
    return [];
  }
  const grants = await manager.find(RoleGrantEntity, {
    where: { permissionId: permission.id },
  });
  const explicit = await manager.find(RoleGrantActionEntity, {
    where: { permissionId: permission.id, action: RBAC_MANAGE.action },
  });
  const explicitGrantIds = new Set(explicit.map((row) => row.grantId));
  return grants
    .filter((grant) => grant.allActions || explicitGrantIds.has(grant.id))
    .map((grant) => grant.roleId);
}

export async function countActiveRbacManagers(
  manager: EntityManager,
): Promise<number> {
  const roleIds = await managerRoleIds(manager);
  if (roleIds.length === 0) {
    return 0;
  }
  const assignments = await manager.find(UserRoleEntity, {
    where: { roleId: In(roleIds) },
  });
  const userIds = [...new Set(assignments.map((row) => row.userId))];
  if (userIds.length === 0) {
    return 0;
  }
  return manager.count(UserEntity, {
    where: { id: In(userIds), status: USER_STATUSES.ACTIVE },
  });
}
