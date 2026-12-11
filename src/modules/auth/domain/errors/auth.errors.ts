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
  constructor() {
    super(
      'VERIFICATION_INVALID',
      'Confirmation code or token is invalid or expired.',
    );
  }
}

export class VerificationAttemptsExceededError extends AuthDomainError {
  constructor() {
    super(
      'VERIFICATION_ATTEMPTS_EXCEEDED',
      'Maximum code attempts reached. Request a new code via /auth/register/resend.',
    );
  }
}

export class ResendCooldownError extends AuthDomainError {
  constructor(public readonly retryAfterSeconds: number) {
    super(
      'RESEND_COOLDOWN',
      'A confirmation was sent recently. Please wait before requesting another one.',
    );
  }
}

export class ResendNotAvailableError extends AuthDomainError {
  constructor() {
    super(
      'RESEND_NOT_AVAILABLE',
      'There is no pending registration for this email.',
    );
  }
}

export class MailDeliveryFailedError extends AuthDomainError {
  constructor() {
    super(
      'MAIL_DELIVERY_FAILED',
      'Failed to send a confirmation email. Retry via /auth/register/resend.',
    );
  }
}
