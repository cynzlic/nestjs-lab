import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpStatus,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import {
  AuthDomainError,
  EmailAlreadyTakenError,
  MailDeliveryFailedError,
  ResendCooldownError,
  ResendNotAvailableError,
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
];

@Catch(AuthDomainError)
export class AuthExceptionFilter implements ExceptionFilter<AuthDomainError> {
  catch(exception: AuthDomainError, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();
    const status =
      STATUS_BY_ERROR.find(
        ([errorClass]) => exception instanceof errorClass,
      )?.[1] ?? HttpStatus.BAD_REQUEST;

    if (exception instanceof ResendCooldownError) {
      void reply.header('Retry-After', String(exception.retryAfterSeconds));
    }

    void reply.code(status).send({
      code: exception.code,
      message: exception.message,
    });
  }
}
