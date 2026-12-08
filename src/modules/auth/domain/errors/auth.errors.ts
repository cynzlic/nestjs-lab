export class AuthDomainError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class EmailAlreadyTakenError extends AuthDomainError {
  constructor() {
    super('EMAIL_ALREADY_TAKEN', 'This email is already in use.');
  }
}

export class VerificationInvalidError extends AuthDomainError {
  constructor(message = 'Confirmation code is invalid.') {
    super('VERIFICATION_INVALID', message);
  }
}

export class VerificationTokenInvalidError extends AuthDomainError {
  constructor() {
    super(
      'VERIFICATION_TOKEN_INVALID',
      'Confirmation token is invalid or expired.',
    );
  }
}

export class VerificationAttemptsExceededError extends AuthDomainError {
  constructor() {
    super('VERIFICATION_ATTEMPTS_EXCEEDED', 'Maximum code attempts reached.');
  }
}
