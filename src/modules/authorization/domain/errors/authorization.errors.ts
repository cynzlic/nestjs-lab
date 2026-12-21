import type { ValueOf } from '@/common/types';

export const AUTHORIZATION_DEPENDENCIES = {
  USERS_DB: 'users_db',
  RBAC_POLICY: 'rbac_policy',
  ROUTE_CONFIG: 'route_config',
  RECEIPT_VERIFIER: 'receipt_verifier',
} as const;

export type AuthorizationDependency = ValueOf<
  typeof AUTHORIZATION_DEPENDENCIES
>;

export class AuthorizationError extends Error {
  constructor(
    public readonly code: string,
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class AuthorizationUnavailableError extends AuthorizationError {
  constructor(public readonly dependency: AuthorizationDependency) {
    super(
      'authorization_unavailable',
      503,
      'Authorization is temporarily unavailable. Please retry later.',
    );
  }
}

export class PermissionDeniedError extends AuthorizationError {
  constructor() {
    super(
      'permission_denied',
      403,
      'You do not have permission to perform this action.',
    );
  }
}

export class OwnershipDeniedError extends AuthorizationError {
  constructor() {
    super('ownership_denied', 403, 'You do not have access to this resource.');
  }
}

export class ResourceNotFoundError extends AuthorizationError {
  constructor() {
    super('not_found', 404, 'The requested resource was not found.');
  }
}
