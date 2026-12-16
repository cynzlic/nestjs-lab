import type { ValueOf } from '@/common/types';

export type PublicErrorDetails = Readonly<
  Record<string, string | number | boolean>
>;

export class AuthDomainError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly publicDetails?: PublicErrorDetails,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class InvalidSessionError extends AuthDomainError {
  constructor() {
    super('invalid_session', 'Session is missing, invalid or expired.');
  }
}

export class CsrfRejectedError extends AuthDomainError {
  constructor() {
    super('csrf_rejected', 'Request origin is not trusted.');
  }
}

export class InvalidCredentialsError extends AuthDomainError {
  constructor() {
    super('invalid_credentials', 'Invalid email or password.');
  }
}

export class LoginChallengeInvalidError extends AuthDomainError {
  constructor(public readonly reason: string) {
    super(
      'invalid_challenge',
      'The confirmation code or link is invalid or expired.',
    );
  }
}

export class LoginChallengeAttemptsExhaustedError extends AuthDomainError {
  constructor() {
    super(
      'attempts_exhausted',
      'Too many invalid codes. Sign in again to get a new code.',
    );
  }
}

export class LoginChallengeLockedError extends AuthDomainError {
  constructor() {
    super(
      'attempts_exhausted',
      'Too many invalid codes. Sign in again to get a new code.',
    );
  }
}

export class LoginChallengeCooldownError extends AuthDomainError {
  constructor(retryAfterSeconds: number) {
    super(
      'resend_cooldown',
      'A confirmation was sent recently. Please wait before requesting another one.',
      { retryAfterSeconds },
    );
  }
}

export class LoginChallengeDeliveryFailedError extends AuthDomainError {
  constructor(details: {
    method: string;
    attemptId: string;
    retryAfterSeconds: number;
  }) {
    super(
      'mail_delivery_failed',
      'Failed to send the confirmation email. Retry via /auth/login/resend.',
      { confirmationRequired: true, ...details },
    );
  }
}

export class RateLimitedError extends AuthDomainError {
  constructor(retryAfterSeconds: number) {
    super('rate_limited', 'Too many requests. Please retry later.', {
      retryAfterSeconds,
    });
  }
}

export const UNAVAILABLE_DEPENDENCIES = {
  DATABASE: 'database',
  SMTP: 'smtp',
  TOKEN_SIGNING: 'token_signing',
} as const;

export type UnavailableDependency = ValueOf<typeof UNAVAILABLE_DEPENDENCIES>;

export class ServiceUnavailableError extends AuthDomainError {
  constructor(public readonly dependency: UnavailableDependency) {
    super(
      'service_unavailable',
      'The service is temporarily unavailable. Please retry later.',
    );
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
