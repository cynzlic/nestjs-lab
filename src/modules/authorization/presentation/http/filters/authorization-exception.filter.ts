import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpStatus,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@auth/domain/errors/auth.errors';
import { AuthorizationError } from '@/modules/authorization/domain/errors/authorization.errors';

type HandledError =
  | AuthorizationError
  | InvalidSessionError
  | CsrfRejectedError;

function statusOf(exception: HandledError): number {
  if (exception instanceof AuthorizationError) {
    return exception.status;
  }
  return exception instanceof InvalidSessionError
    ? HttpStatus.UNAUTHORIZED
    : HttpStatus.FORBIDDEN;
}

@Catch(AuthorizationError, InvalidSessionError, CsrfRejectedError)
export class AuthorizationExceptionFilter implements ExceptionFilter<HandledError> {
  catch(exception: HandledError, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();
    void reply
      .header('Cache-Control', 'no-store')
      .code(statusOf(exception))
      .send({ code: exception.code, message: exception.message });
  }
}
