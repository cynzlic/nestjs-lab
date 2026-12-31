export class RbacDomainError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class RolesUnavailableError extends RbacDomainError {
  constructor() {
    super('ROLES_UNAVAILABLE', 'Role assignments are temporarily unavailable.');
  }
}

export class RoleNotFoundError extends RbacDomainError {
  constructor(public readonly roleName: string) {
    super('ROLE_NOT_FOUND', `Role "${roleName}" is not configured.`);
  }
}
