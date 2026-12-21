import { createParamDecorator, type ExecutionContext } from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import type { AuthenticatedPrincipal } from '@auth/application/services/session-access.service';
import { InvalidSessionError } from '@auth/domain/errors/auth.errors';

export type AuthenticatedRequest = FastifyRequest & {
  auth?: AuthenticatedPrincipal;
};

export function currentUserIdOf(request: AuthenticatedRequest): string {
  const userId = request.auth?.userId;
  if (userId === undefined) {
    throw new InvalidSessionError();
  }
  return userId;
}

export const CurrentUserId = createParamDecorator(
  (_data: unknown, context: ExecutionContext): string =>
    currentUserIdOf(context.switchToHttp().getRequest<AuthenticatedRequest>()),
);
