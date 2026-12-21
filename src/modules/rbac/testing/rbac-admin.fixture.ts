import { randomUUID } from 'crypto';
import type { DataSource } from 'typeorm';
import type { ConfigService } from '@/core/config/config.service';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import type { RbacAdminActor } from '@/modules/rbac/application/commands/rbac-admin.command';
import type { RbacAuditPort } from '@/modules/rbac/application/ports/rbac-audit.port';
import { GrantAdminService } from '@/modules/rbac/application/services/grant-admin.service';
import { PermissionAdminService } from '@/modules/rbac/application/services/permission-admin.service';
import { RbacBootstrapService } from '@/modules/rbac/application/services/rbac-bootstrap.service';
import { RbacMutationService } from '@/modules/rbac/application/services/rbac-mutation.service';
import type { RbacSnapshotService } from '@/modules/rbac/application/services/rbac-snapshot.service';
import { RoleAdminService } from '@/modules/rbac/application/services/role-admin.service';
import { UserRoleAdminService } from '@/modules/rbac/application/services/user-role-admin.service';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';

export function seedUser(
  db: InMemoryDataSource,
  status: UserStatus = USER_STATUSES.ACTIVE,
): string {
  const id = randomUUID();
  db.seed(UserEntity, [
    Object.assign(new UserEntity(), {
      id,
      email: `${id}@example.com`,
      passwordHash: 'hash',
      status,
      createdAt: new Date(),
    }),
  ]);
  return id;
}

export function createRbacFixture(env: Record<string, unknown> = {}) {
  const db = new InMemoryDataSource();
  db.seed(RbacPolicyEntity, [
    Object.assign(new RbacPolicyEntity(), { id: 1, version: '1' }),
  ]);
  const dataSource = db as unknown as DataSource;
  const audit = { record: jest.fn() } satisfies RbacAuditPort;
  const current = jest.fn(() => Promise.resolve({ version: '1' }));
  const snapshots = { current } as unknown as RbacSnapshotService;
  const config = {
    get: (key: string) => env[key],
  } as unknown as ConfigService;
  const mutations = new RbacMutationService(dataSource, snapshots, audit);
  return {
    db,
    audit,
    current,
    bootstrap: new RbacBootstrapService(dataSource, config, snapshots, audit),
    roles: new RoleAdminService(dataSource, mutations),
    permissions: new PermissionAdminService(dataSource, mutations),
    grants: new GrantAdminService(dataSource, mutations),
    userRoles: new UserRoleAdminService(dataSource, mutations),
    version: () => String(db.all(RbacPolicyEntity)[0]?.version),
    roleId: (name: string) =>
      db.all(RoleEntity).find((role) => role.name === name)?.id ?? '',
  };
}

export function actorFor(actorUserId: string): RbacAdminActor {
  return { actorUserId, operation: 'rbac.test', requestId: 'req-1' };
}
