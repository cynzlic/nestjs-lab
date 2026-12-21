import { randomUUID } from 'crypto';
import {
  Inject,
  Injectable,
  type OnApplicationBootstrap,
} from '@nestjs/common';
import { DataSource, type EntityManager } from 'typeorm';
import { ConfigService } from '@/core/config/config.service';
import { USER_STATUSES, UserEntity } from '@auth/domain/entities/user.entity';
import {
  RBAC_AUDIT_EVENTS,
  RBAC_AUDIT_PORT,
  type RbacAuditPort,
} from '@/modules/rbac/application/ports/rbac-audit.port';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { ROLES, RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import {
  BOOTSTRAP_GRANTS,
  BOOTSTRAP_PERMISSIONS,
  BOOTSTRAP_ROLES,
} from '@/modules/rbac/domain/policies/rbac-bootstrap.policy';
import { bumpPolicyVersion, lockPolicyVersion } from './rbac-policy-version';
import { RbacSnapshotService } from './rbac-snapshot.service';

export interface RbacBootstrapResult {
  readonly seeded: boolean;
  readonly policyVersion: string;
  readonly adminAssigned: boolean;
  readonly defaultRoleAssignments: number;
}

async function isConfigurationEmpty(manager: EntityManager): Promise<boolean> {
  const permissions = await manager.count(PermissionEntity, {});
  const grants = await manager.count(RoleGrantEntity, {});
  return permissions === 0 && grants === 0;
}

async function ensureRoles(
  manager: EntityManager,
): Promise<Map<string, string>> {
  const ids = new Map<string, string>();
  for (const { name, description } of BOOTSTRAP_ROLES) {
    const existing = await manager.findOne(RoleEntity, { where: { name } });
    if (existing !== null) {
      ids.set(name, existing.id);
      continue;
    }
    const now = new Date();
    const role = Object.assign(new RoleEntity(), {
      id: randomUUID(),
      name,
      description,
      createdAt: now,
      updatedAt: now,
    });
    await manager.insert(RoleEntity, role);
    ids.set(name, role.id);
  }
  return ids;
}

async function seedPermissions(
  manager: EntityManager,
): Promise<Map<string, string>> {
  const ids = new Map<string, string>();
  for (const { name, description, actions } of BOOTSTRAP_PERMISSIONS) {
    const now = new Date();
    const permission = Object.assign(new PermissionEntity(), {
      id: randomUUID(),
      name,
      description,
      createdAt: now,
      updatedAt: now,
    });
    await manager.insert(PermissionEntity, permission);
    await manager.insert(
      PermissionActionEntity,
      actions.map((action) =>
        Object.assign(new PermissionActionEntity(), {
          permissionId: permission.id,
          action,
        }),
      ),
    );
    ids.set(name, permission.id);
  }
  return ids;
}

async function seedGrants(
  manager: EntityManager,
  roles: ReadonlyMap<string, string>,
  permissions: ReadonlyMap<string, string>,
): Promise<void> {
  for (const { role, permission, actions } of BOOTSTRAP_GRANTS) {
    const now = new Date();
    const grant = Object.assign(new RoleGrantEntity(), {
      id: randomUUID(),
      roleId: roles.get(role),
      permissionId: permissions.get(permission),
      allActions: actions.length === 0,
      createdAt: now,
      updatedAt: now,
    });
    await manager.insert(RoleGrantEntity, grant);
    if (actions.length > 0) {
      await manager.insert(
        RoleGrantActionEntity,
        actions.map((action) =>
          Object.assign(new RoleGrantActionEntity(), {
            grantId: grant.id,
            permissionId: grant.permissionId,
            action,
          }),
        ),
      );
    }
  }
}

function assignment(userId: string, roleId: string): UserRoleEntity {
  return Object.assign(new UserRoleEntity(), {
    userId,
    roleId,
    assignedAt: new Date(),
  });
}

@Injectable()
export class RbacBootstrapService implements OnApplicationBootstrap {
  constructor(
    private readonly dataSource: DataSource,
    private readonly config: ConfigService,
    private readonly snapshots: RbacSnapshotService,
    @Inject(RBAC_AUDIT_PORT)
    private readonly audit: RbacAuditPort,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    await this.bootstrap();
    try {
      await this.snapshots.current();
    } catch {
      return;
    }
  }

  async bootstrap(): Promise<RbacBootstrapResult> {
    const result = await this.dataSource.transaction(async (manager) => {
      const previousVersion = await lockPolicyVersion(manager);
      if (!(await isConfigurationEmpty(manager))) {
        return {
          seeded: false,
          policyVersion: previousVersion,
          adminAssigned: false,
          defaultRoleAssignments: 0,
        };
      }
      const roles = await ensureRoles(manager);
      const permissions = await seedPermissions(manager);
      await seedGrants(manager, roles, permissions);
      const adminAssigned = await this.assignAdmin(
        manager,
        roles.get(ROLES.ADMIN) ?? '',
      );
      const defaultRoleAssignments = await this.assignDefaultRole(
        manager,
        roles.get(ROLES.USER) ?? '',
      );
      const policyVersion = await bumpPolicyVersion(manager, previousVersion);
      return {
        seeded: true,
        policyVersion,
        adminAssigned,
        defaultRoleAssignments,
      };
    });
    this.audit.record(
      result.seeded
        ? RBAC_AUDIT_EVENTS.BOOTSTRAP_COMPLETED
        : RBAC_AUDIT_EVENTS.BOOTSTRAP_SKIPPED,
      {
        policyVersion: result.policyVersion,
        assignedUsers: result.defaultRoleAssignments,
      },
    );
    return result;
  }

  private async assignAdmin(
    manager: EntityManager,
    adminRoleId: string,
  ): Promise<boolean> {
    const adminUserId = this.config.get('RBAC_BOOTSTRAP_ADMIN_USER_ID');
    if (typeof adminUserId !== 'string' || adminUserId.length === 0) {
      return false;
    }
    const user = await manager.findOne(UserEntity, {
      where: { id: adminUserId },
      select: { id: true, status: true },
    });
    if (user === null || user.status !== USER_STATUSES.ACTIVE) {
      this.audit.record(RBAC_AUDIT_EVENTS.BOOTSTRAP_ADMIN_MISSING);
      return false;
    }
    const existing = await manager.findOne(UserRoleEntity, {
      where: { userId: user.id, roleId: adminRoleId },
    });
    if (existing === null) {
      await manager.insert(UserRoleEntity, assignment(user.id, adminRoleId));
    }
    return true;
  }

  private async assignDefaultRole(
    manager: EntityManager,
    userRoleId: string,
  ): Promise<number> {
    const users = await manager.find(UserEntity, {
      select: { id: true, status: true },
    });
    const assigned = new Set(
      (
        await manager.find(UserRoleEntity, {
          select: { userId: true, roleId: true },
        })
      ).map((row) => row.userId),
    );
    const candidates = users.filter(
      (user) => user.status !== USER_STATUSES.PENDING && !assigned.has(user.id),
    );
    if (candidates.length > 0) {
      await manager.insert(
        UserRoleEntity,
        candidates.map((user) => assignment(user.id, userRoleId)),
      );
    }
    return candidates.length;
  }
}
