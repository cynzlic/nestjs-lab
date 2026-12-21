import { randomUUID } from 'crypto';
import { Injectable } from '@nestjs/common';
import { DataSource, type EntityManager } from 'typeorm';
import type {
  CreateGrantCommand,
  RbacAdminActor,
  UpdateGrantCommand,
} from '@/modules/rbac/application/commands/rbac-admin.command';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import {
  RBAC_CONFLICTS,
  RBAC_TARGETS,
  RbacConflictError,
  RbacNotFoundError,
  RbacValidationError,
} from '@/modules/rbac/domain/errors/rbac.errors';
import { normalizeActionList } from '@/modules/rbac/domain/policies/rbac-naming.policy';
import type { GrantView } from './rbac-admin.views';
import { RbacMutationService, readRbacStore } from './rbac-mutation.service';

function toGrantView(
  grant: RoleGrantEntity,
  actions: readonly string[],
): GrantView {
  return {
    id: grant.id,
    roleId: grant.roleId,
    permissionId: grant.permissionId,
    allActions: grant.allActions,
    actions: grant.allActions ? [] : [...actions].sort(),
    createdAt: grant.createdAt,
    updatedAt: grant.updatedAt,
  };
}

function compareGrants(a: GrantView, b: GrantView): number {
  return (
    a.roleId.localeCompare(b.roleId) ||
    a.permissionId.localeCompare(b.permissionId)
  );
}

async function findGrant(
  manager: EntityManager,
  grantId: string,
): Promise<RoleGrantEntity> {
  const grant = await manager.findOne(RoleGrantEntity, {
    where: { id: grantId },
  });
  if (grant === null) {
    throw new RbacNotFoundError(RBAC_TARGETS.GRANT);
  }
  return grant;
}

async function assertExists(
  manager: EntityManager,
  command: CreateGrantCommand,
): Promise<void> {
  const role = await manager.findOne(RoleEntity, {
    where: { id: command.roleId },
  });
  if (role === null) {
    throw new RbacNotFoundError(RBAC_TARGETS.ROLE);
  }
  const permission = await manager.findOne(PermissionEntity, {
    where: { id: command.permissionId },
  });
  if (permission === null) {
    throw new RbacNotFoundError(RBAC_TARGETS.PERMISSION);
  }
}

function requestedActions(actions: readonly unknown[] | undefined): string[] {
  return actions === undefined || actions.length === 0
    ? []
    : normalizeActionList(actions);
}

async function assertDeclared(
  manager: EntityManager,
  permissionId: string,
  actions: readonly string[],
): Promise<void> {
  if (actions.length === 0) {
    return;
  }
  const declared = new Set(
    (
      await manager.find(PermissionActionEntity, { where: { permissionId } })
    ).map((row) => row.action),
  );
  if (!actions.every((action) => declared.has(action))) {
    throw new RbacValidationError('actions');
  }
}

function grantActionRows(
  grant: RoleGrantEntity,
  actions: readonly string[],
): RoleGrantActionEntity[] {
  return actions.map((action) =>
    Object.assign(new RoleGrantActionEntity(), {
      grantId: grant.id,
      permissionId: grant.permissionId,
      action,
    }),
  );
}

@Injectable()
export class GrantAdminService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly mutations: RbacMutationService,
  ) {}

  async list(): Promise<GrantView[]> {
    const [grants, actions] = await readRbacStore(() =>
      Promise.all([
        this.dataSource.getRepository(RoleGrantEntity).find({}),
        this.dataSource.getRepository(RoleGrantActionEntity).find({}),
      ]),
    );
    return grants
      .map((grant) =>
        toGrantView(
          grant,
          actions
            .filter((row) => row.grantId === grant.id)
            .map((row) => row.action),
        ),
      )
      .sort(compareGrants);
  }

  create(
    actor: RbacAdminActor,
    command: CreateGrantCommand,
  ): Promise<GrantView> {
    const actions = requestedActions(command.actions);
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.GRANT,
      guardManagers: true,
      work: async (manager) => {
        await assertExists(manager, command);
        const existing = await manager.findOne(RoleGrantEntity, {
          where: { roleId: command.roleId, permissionId: command.permissionId },
        });
        if (existing !== null) {
          throw new RbacConflictError(RBAC_CONFLICTS.GRANT_EXISTS);
        }
        await assertDeclared(manager, command.permissionId, actions);
        const now = new Date();
        const grant = Object.assign(new RoleGrantEntity(), {
          id: randomUUID(),
          roleId: command.roleId,
          permissionId: command.permissionId,
          allActions: actions.length === 0,
          createdAt: now,
          updatedAt: now,
        });
        await manager.insert(RoleGrantEntity, grant);
        if (actions.length > 0) {
          await manager.insert(
            RoleGrantActionEntity,
            grantActionRows(grant, actions),
          );
        }
        return { targetId: grant.id, value: toGrantView(grant, actions) };
      },
    });
  }

  update(
    actor: RbacAdminActor,
    grantId: string,
    command: UpdateGrantCommand,
  ): Promise<GrantView> {
    const actions = requestedActions(command.actions);
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.GRANT,
      guardManagers: true,
      work: async (manager) => {
        const grant = await findGrant(manager, grantId);
        await assertDeclared(manager, grant.permissionId, actions);
        await manager.delete(RoleGrantActionEntity, { grantId: grant.id });
        const updated = Object.assign(new RoleGrantEntity(), grant, {
          allActions: actions.length === 0,
          updatedAt: new Date(),
        });
        await manager.update(
          RoleGrantEntity,
          { id: grant.id },
          { allActions: updated.allActions, updatedAt: updated.updatedAt },
        );
        if (actions.length > 0) {
          await manager.insert(
            RoleGrantActionEntity,
            grantActionRows(grant, actions),
          );
        }
        return { targetId: grant.id, value: toGrantView(updated, actions) };
      },
    });
  }

  async remove(actor: RbacAdminActor, grantId: string): Promise<void> {
    await this.mutations.run(actor, {
      targetType: RBAC_TARGETS.GRANT,
      guardManagers: true,
      work: async (manager) => {
        const grant = await findGrant(manager, grantId);
        await manager.delete(RoleGrantActionEntity, { grantId: grant.id });
        await manager.delete(RoleGrantEntity, { id: grant.id });
        return { targetId: grant.id, value: undefined };
      },
    });
  }
}
