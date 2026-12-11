import type { EntityManager } from 'typeorm';

export const ROLE_ASSIGNER_PORT = Symbol('ROLE_ASSIGNER_PORT');

export interface RoleAssignerPort {
  assignDefaultRole(manager: EntityManager, userId: string): Promise<void>;
}
