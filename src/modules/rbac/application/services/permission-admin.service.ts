import { randomUUID } from 'crypto';
import { Injectable } from '@nestjs/common';
import { DataSource, In, type EntityManager } from 'typeorm';
import type {
  RbacAdminActor,
  SavePermissionCommand,
} from '@/modules/rbac/application/commands/rbac-admin.command';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import {
  RBAC_CONFLICTS,
  RBAC_TARGETS,
  RbacConflictError,
  RbacNotFoundError,
} from '@/modules/rbac/domain/errors/rbac.errors';
import {
  normalizeDescription,
  normalizePermissionActions,
  normalizeRbacName,
} from '@/modules/rbac/domain/policies/rbac-naming.policy';
import { byName, type PermissionView } from './rbac-admin.views';
import { RbacMutationService, readRbacStore } from './rbac-mutation.service';

function toPermissionView(
  permission: PermissionEntity,
  actions: readonly string[],
): PermissionView {
  return {
    id: permission.id,
    name: permission.name,
    description: permission.description ?? null,
    actions: [...actions].sort(),
    createdAt: permission.createdAt,
    updatedAt: permission.updatedAt,
  };
}

async function findPermission(
  manager: EntityManager,
  permissionId: string,
): Promise<PermissionEntity> {
  const permission = await manager.findOne(PermissionEntity, {
    where: { id: permissionId },
  });
  if (permission === null) {
    throw new RbacNotFoundError(RBAC_TARGETS.PERMISSION);
  }
  return permission;
}

async function assertNameFree(
  manager: EntityManager,
  name: string,
  ownId?: string,
): Promise<void> {
  const existing = await manager.findOne(PermissionEntity, {
    where: { name },
  });
  if (existing !== null && existing.id !== ownId) {
    throw new RbacConflictError(RBAC_CONFLICTS.NAME_TAKEN);
  }
}

function actionRows(
  permissionId: string,
  actions: readonly string[],
): PermissionActionEntity[] {
  return actions.map((action) =>
    Object.assign(new PermissionActionEntity(), { permissionId, action }),
  );
}

@Injectable()
export class PermissionAdminService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly mutations: RbacMutationService,
  ) {}

  async list(): Promise<PermissionView[]> {
    const [permissions, actions] = await readRbacStore(() =>
      Promise.all([
        this.dataSource.getRepository(PermissionEntity).find({}),
        this.dataSource.getRepository(PermissionActionEntity).find({}),
      ]),
    );
    return permissions
      .map((permission) =>
        toPermissionView(
          permission,
          actions
            .filter((row) => row.permissionId === permission.id)
            .map((row) => row.action),
        ),
      )
      .sort(byName);
  }

  create(
    actor: RbacAdminActor,
    command: SavePermissionCommand,
  ): Promise<PermissionView> {
    const name = normalizeRbacName(command.name);
    const description = normalizeDescription(command.description);
    const actions = normalizePermissionActions(command.actions);
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.PERMISSION,
      guardManagers: false,
      work: async (manager) => {
        await assertNameFree(manager, name);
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
          actionRows(permission.id, actions),
        );
        return {
          targetId: permission.id,
          value: toPermissionView(permission, actions),
        };
      },
    });
  }

  update(
    actor: RbacAdminActor,
    permissionId: string,
    command: SavePermissionCommand,
  ): Promise<PermissionView> {
    const name = normalizeRbacName(command.name);
    const description = normalizeDescription(command.description);
    const actions = normalizePermissionActions(command.actions);
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.PERMISSION,
      guardManagers: true,
      work: async (manager) => {
        const permission = await findPermission(manager, permissionId);
        await assertNameFree(manager, name, permission.id);
        await this.replaceActions(manager, permission.id, actions);
        const updatedAt = new Date();
        await manager.update(
          PermissionEntity,
          { id: permission.id },
          { name, description, updatedAt },
        );
        return {
          targetId: permission.id,
          value: toPermissionView(
            { ...permission, name, description, updatedAt },
            actions,
          ),
        };
      },
    });
  }

  async remove(actor: RbacAdminActor, permissionId: string): Promise<void> {
    await this.mutations.run(actor, {
      targetType: RBAC_TARGETS.PERMISSION,
      guardManagers: true,
      work: async (manager) => {
        const permission = await findPermission(manager, permissionId);
        const grant = await manager.findOne(RoleGrantEntity, {
          where: { permissionId: permission.id },
        });
        if (grant !== null) {
          throw new RbacConflictError(RBAC_CONFLICTS.IN_USE);
        }
        await manager.delete(PermissionActionEntity, {
          permissionId: permission.id,
        });
        await manager.delete(PermissionEntity, { id: permission.id });
        return { targetId: permission.id, value: undefined };
      },
    });
  }

  private async replaceActions(
    manager: EntityManager,
    permissionId: string,
    actions: readonly string[],
  ): Promise<void> {
    const current = (
      await manager.find(PermissionActionEntity, { where: { permissionId } })
    ).map((row) => row.action);
    const removed = current.filter((action) => !actions.includes(action));
    const added = actions.filter((action) => !current.includes(action));
    if (removed.length > 0) {
      const referenced = await manager.findOne(RoleGrantActionEntity, {
        where: { permissionId, action: In(removed) },
      });
      if (referenced !== null) {
        throw new RbacConflictError(RBAC_CONFLICTS.ACTION_IN_USE);
      }
      await manager.delete(PermissionActionEntity, {
        permissionId,
        action: In(removed),
      });
    }
    if (added.length > 0) {
      await manager.insert(
        PermissionActionEntity,
        actionRows(permissionId, added),
      );
    }
  }
}
