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
  VerificationAttemptsExceededError,
  VerificationInvalidError,
  VerificationTokenInvalidError,
} from '@auth/domain/errors/auth.errors';

@Catch(AuthDomainError)
export class AuthExceptionFilter implements ExceptionFilter<AuthDomainError> {
  catch(exception: AuthDomainError, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();
    const status = this.mapStatus(exception);

    void reply.code(status).send({
      code: exception.code,
      message: exception.message,
    });
  }

  private mapStatus(exception: AuthDomainError): number {
    if (exception instanceof EmailAlreadyTakenError) {
      return HttpStatus.CONFLICT;
    }
    if (exception instanceof VerificationAttemptsExceededError) {
      return HttpStatus.TOO_MANY_REQUESTS;
    }
    if (
      exception instanceof VerificationInvalidError ||
      exception instanceof VerificationTokenInvalidError
    ) {
      return HttpStatus.BAD_REQUEST;
    }
    return HttpStatus.BAD_REQUEST;
  }
}
