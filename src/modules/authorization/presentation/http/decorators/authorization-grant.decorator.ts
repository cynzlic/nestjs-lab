import { createParamDecorator, type ExecutionContext } from '@nestjs/common';
import type { AuthorizationGrant } from '@/modules/authorization/application/services/request-authorization.service';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type { AuthorizationRequest } from '../guards/authorization.guard';

export function grantFrom(request: AuthorizationRequest): AuthorizationGrant {
  if (request.authorization === undefined) {
    throw new AuthorizationUnavailableError(
      AUTHORIZATION_DEPENDENCIES.ROUTE_CONFIG,
    );
  }
  return request.authorization;
}

export const Grant = createParamDecorator(
  (_data: unknown, context: ExecutionContext): AuthorizationGrant =>
    grantFrom(context.switchToHttp().getRequest<AuthorizationRequest>()),
);
