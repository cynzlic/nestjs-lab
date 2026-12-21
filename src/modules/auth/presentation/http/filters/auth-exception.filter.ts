import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpStatus,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import {
  AuthDomainError,
  CsrfRejectedError,
  EmailAlreadyTakenError,
  InvalidCredentialsError,
  InvalidSessionError,
  LoginChallengeAttemptsExhaustedError,
  LoginChallengeCooldownError,
  LoginChallengeDeliveryFailedError,
  LoginChallengeInvalidError,
  LoginChallengeLockedError,
  RateLimitedError,
  MailDeliveryFailedError,
  ResendCooldownError,
  ResendNotAvailableError,
  ServiceUnavailableError,
  VerificationAttemptsExceededError,
  VerificationInvalidError,
} from '@auth/domain/errors/auth.errors';

type AuthErrorClass = abstract new (...args: never[]) => AuthDomainError;

const STATUS_BY_ERROR: ReadonlyArray<[AuthErrorClass, HttpStatus]> = [
  [EmailAlreadyTakenError, HttpStatus.CONFLICT],
  [VerificationInvalidError, HttpStatus.BAD_REQUEST],
  [ResendNotAvailableError, HttpStatus.BAD_REQUEST],
  [VerificationAttemptsExceededError, HttpStatus.TOO_MANY_REQUESTS],
  [ResendCooldownError, HttpStatus.TOO_MANY_REQUESTS],
  [MailDeliveryFailedError, HttpStatus.SERVICE_UNAVAILABLE],
  [InvalidSessionError, HttpStatus.UNAUTHORIZED],
  [InvalidCredentialsError, HttpStatus.UNAUTHORIZED],
  [LoginChallengeInvalidError, HttpStatus.BAD_REQUEST],
  [LoginChallengeAttemptsExhaustedError, HttpStatus.BAD_REQUEST],
  [LoginChallengeLockedError, HttpStatus.TOO_MANY_REQUESTS],
  [LoginChallengeCooldownError, HttpStatus.TOO_MANY_REQUESTS],
  [LoginChallengeDeliveryFailedError, HttpStatus.SERVICE_UNAVAILABLE],
  [RateLimitedError, HttpStatus.TOO_MANY_REQUESTS],
  [CsrfRejectedError, HttpStatus.FORBIDDEN],
  [ServiceUnavailableError, HttpStatus.SERVICE_UNAVAILABLE],
];

export function statusForAuthError(exception: AuthDomainError): HttpStatus {
  return (
    STATUS_BY_ERROR.find(
      ([errorClass]) => exception instanceof errorClass,
    )?.[1] ?? HttpStatus.BAD_REQUEST
  );
}

function retryAfterOf(exception: AuthDomainError): number | undefined {
  const value = exception.publicDetails?.retryAfterSeconds;
  if (typeof value === 'number') {
    return value;
  }
  return exception instanceof ResendCooldownError
    ? exception.retryAfterSeconds
    : undefined;
}

@Catch(AuthDomainError)
export class AuthExceptionFilter implements ExceptionFilter<AuthDomainError> {
  catch(exception: AuthDomainError, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();
    const status = statusForAuthError(exception);

    const retryAfter = retryAfterOf(exception);
    if (retryAfter !== undefined) {
      void reply.header('Retry-After', String(retryAfter));
    }

    void reply.header('Cache-Control', 'no-store');
    void reply.code(status).send({
      code: exception.code,
      message: exception.message,
      ...exception.publicDetails,
    });
  }
}
