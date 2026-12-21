import { randomUUID } from 'crypto';
import { Injectable } from '@nestjs/common';
import { DataSource, type EntityManager } from 'typeorm';
import type {
  RbacAdminActor,
  SaveRoleCommand,
} from '@/modules/rbac/application/commands/rbac-admin.command';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import {
  DEFAULT_ROLE,
  RoleEntity,
} from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import {
  RBAC_CONFLICTS,
  RBAC_TARGETS,
  RbacConflictError,
  RbacNotFoundError,
} from '@/modules/rbac/domain/errors/rbac.errors';
import {
  normalizeDescription,
  normalizeRbacName,
} from '@/modules/rbac/domain/policies/rbac-naming.policy';
import { byName, type RoleView } from './rbac-admin.views';
import { RbacMutationService, readRbacStore } from './rbac-mutation.service';

function toRoleView(role: RoleEntity): RoleView {
  return {
    id: role.id,
    name: role.name,
    description: role.description ?? null,
    createdAt: role.createdAt,
    updatedAt: role.updatedAt ?? role.createdAt,
  };
}

async function findRole(
  manager: EntityManager,
  roleId: string,
): Promise<RoleEntity> {
  const role = await manager.findOne(RoleEntity, { where: { id: roleId } });
  if (role === null) {
    throw new RbacNotFoundError(RBAC_TARGETS.ROLE);
  }
  return role;
}

async function assertNameFree(
  manager: EntityManager,
  name: string,
  ownId?: string,
): Promise<void> {
  const existing = await manager.findOne(RoleEntity, { where: { name } });
  if (existing !== null && existing.id !== ownId) {
    throw new RbacConflictError(RBAC_CONFLICTS.NAME_TAKEN);
  }
}

@Injectable()
export class RoleAdminService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly mutations: RbacMutationService,
  ) {}

  async list(): Promise<RoleView[]> {
    const roles = await readRbacStore(() =>
      this.dataSource.getRepository(RoleEntity).find({}),
    );
    return roles.map(toRoleView).sort(byName);
  }

  create(actor: RbacAdminActor, command: SaveRoleCommand): Promise<RoleView> {
    const name = normalizeRbacName(command.name);
    const description = normalizeDescription(command.description);
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.ROLE,
      guardManagers: false,
      work: async (manager) => {
        await assertNameFree(manager, name);
        const now = new Date();
        const role = Object.assign(new RoleEntity(), {
          id: randomUUID(),
          name,
          description,
          createdAt: now,
          updatedAt: now,
        });
        await manager.insert(RoleEntity, role);
        return { targetId: role.id, value: toRoleView(role) };
      },
    });
  }

  update(
    actor: RbacAdminActor,
    roleId: string,
    command: SaveRoleCommand,
  ): Promise<RoleView> {
    const name = normalizeRbacName(command.name);
    const description = normalizeDescription(command.description);
    return this.mutations.run(actor, {
      targetType: RBAC_TARGETS.ROLE,
      guardManagers: false,
      work: async (manager) => {
        const role = await findRole(manager, roleId);
        if (role.name === DEFAULT_ROLE && name !== DEFAULT_ROLE) {
          throw new RbacConflictError(RBAC_CONFLICTS.RESERVED_ROLE);
        }
        await assertNameFree(manager, name, role.id);
        const updatedAt = new Date();
        await manager.update(
          RoleEntity,
          { id: role.id },
          { name, description, updatedAt },
        );
        return {
          targetId: role.id,
          value: toRoleView({ ...role, name, description, updatedAt }),
        };
      },
    });
  }

  async remove(actor: RbacAdminActor, roleId: string): Promise<void> {
    await this.mutations.run(actor, {
      targetType: RBAC_TARGETS.ROLE,
      guardManagers: false,
      work: async (manager) => {
        const role = await findRole(manager, roleId);
        if (role.name === DEFAULT_ROLE) {
          throw new RbacConflictError(RBAC_CONFLICTS.RESERVED_ROLE);
        }
        const grant = await manager.findOne(RoleGrantEntity, {
          where: { roleId: role.id },
        });
        const assignment = await manager.findOne(UserRoleEntity, {
          where: { roleId: role.id },
        });
        if (grant !== null || assignment !== null) {
          throw new RbacConflictError(RBAC_CONFLICTS.IN_USE);
        }
        await manager.delete(RoleEntity, { id: role.id });
        return { targetId: role.id, value: undefined };
      },
    });
  }
}
