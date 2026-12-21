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
