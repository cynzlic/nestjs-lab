import {
  applyDecorators,
  createParamDecorator,
  type ExecutionContext,
  UseFilters,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiNotFoundResponse,
  ApiTags,
} from '@nestjs/swagger';
import type { AuthorizationRequest } from '@/modules/authorization/presentation/http/guards/authorization.guard';
import { grantFrom } from '@/modules/authorization/presentation/http/decorators/authorization-grant.decorator';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type { RbacAdminActor } from '@/modules/rbac/application/commands/rbac-admin.command';
import { RbacAdminExceptionFilter } from '../filters/rbac-admin-exception.filter';
import { RbacErrorDoc } from '../schemas/rbac-admin.openapi';

export function actorFromRequest(
  request: AuthorizationRequest,
): RbacAdminActor {
  const grant = grantFrom(request);
  if (grant.mode !== 'session') {
    throw new AuthorizationUnavailableError(
      AUTHORIZATION_DEPENDENCIES.ROUTE_CONFIG,
    );
  }
  return {
    actorUserId: grant.userId,
    operation: grant.operation,
    requestId: grant.requestId,
  };
}

export const AdminActor = createParamDecorator(
  (_data: unknown, context: ExecutionContext): RbacAdminActor =>
    actorFromRequest(context.switchToHttp().getRequest<AuthorizationRequest>()),
);

export function RbacAdminController(): ClassDecorator {
  return applyDecorators(
    ApiTags('rbac-admin'),
    UseFilters(RbacAdminExceptionFilter),
    ApiBadRequestResponse({
      description: 'VALIDATION_FAILED',
      type: RbacErrorDoc,
    }),
    ApiNotFoundResponse({ description: 'not_found', type: RbacErrorDoc }),
    ApiConflictResponse({
      description:
        'name_taken | in_use | action_in_use | grant_exists | last_admin | reserved_role | constraint_conflict',
      type: RbacErrorDoc,
    }),
  );
}
