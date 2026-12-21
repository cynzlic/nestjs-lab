import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import {
  UsersError,
  UsersRateLimitedError,
} from '@/modules/users/domain/errors/users.errors';

@Catch(UsersError)
export class UsersExceptionFilter implements ExceptionFilter<UsersError> {
  catch(exception: UsersError, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();
    if (exception instanceof UsersRateLimitedError) {
      void reply.header('Retry-After', String(exception.retryAfterSeconds));
    }
    void reply
      .header('Cache-Control', 'no-store')
      .header('Content-Type', 'application/json; charset=utf-8')
      .code(exception.status)
      .send({ code: exception.code, message: exception.message });
  }
}
