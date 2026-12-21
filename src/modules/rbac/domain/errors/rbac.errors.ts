import type { ValueOf } from '@/common/types';

export class RbacDomainError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class RoleNotFoundError extends RbacDomainError {
  constructor(public readonly roleName: string) {
    super('ROLE_NOT_FOUND', `Role "${roleName}" is not configured.`);
  }
}

export class RbacPolicyUnavailableError extends RbacDomainError {
  constructor(public readonly reason: string) {
    super(
      'authorization_unavailable',
      'Authorization is temporarily unavailable. Please retry later.',
    );
  }
}

export class RbacStoreUnavailableError extends RbacDomainError {
  constructor() {
    super(
      'service_unavailable',
      'The service is temporarily unavailable. Please retry later.',
    );
  }
}

export class RbacValidationError extends RbacDomainError {
  constructor(public readonly field: string) {
    super('VALIDATION_FAILED', 'Fields validation failed');
  }
}

export const RBAC_TARGETS = {
  ROLE: 'role',
  PERMISSION: 'permission',
  GRANT: 'grant',
  USER: 'user',
} as const;

export type RbacTarget = ValueOf<typeof RBAC_TARGETS>;

export class RbacNotFoundError extends RbacDomainError {
  constructor(public readonly target: RbacTarget) {
    super('not_found', 'The requested resource was not found.');
  }
}

export const RBAC_CONFLICTS = {
  NAME_TAKEN: 'name_taken',
  IN_USE: 'in_use',
  ACTION_IN_USE: 'action_in_use',
  GRANT_EXISTS: 'grant_exists',
  LAST_ADMIN: 'last_admin',
  RESERVED_ROLE: 'reserved_role',
  CONSTRAINT: 'constraint_conflict',
} as const;

export type RbacConflict = ValueOf<typeof RBAC_CONFLICTS>;

const CONFLICT_MESSAGES: Record<RbacConflict, string> = {
  name_taken: 'The name is already in use.',
  in_use: 'The resource is still referenced and cannot be removed.',
  action_in_use: 'An action that is still granted cannot be removed.',
  grant_exists: 'The role already has a grant for this permission.',
  last_admin: 'At least one user must keep the rbac@manage permission.',
  reserved_role: 'The default role cannot be renamed or removed.',
  constraint_conflict: 'The change conflicts with the current RBAC state.',
};

export class RbacConflictError extends RbacDomainError {
  constructor(public readonly reason: RbacConflict) {
    super(reason, CONFLICT_MESSAGES[reason]);
  }
}
