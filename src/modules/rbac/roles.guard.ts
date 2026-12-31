import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { RbacPrincipalRequest, RoleName } from './rbac.contracts';
import { RolesService } from './roles.service';
import { RolesUnavailableError } from './rbac.errors';
import { REQUIRED_ROLES_KEY } from './require-roles.decorator';

@Injectable()
export class RolesGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly roles: RolesService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const required = this.reflector.getAllAndOverride<RoleName[] | undefined>(
      REQUIRED_ROLES_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!required || required.length === 0) {
      return true;
    }

    const userId = context.switchToHttp().getRequest<RbacPrincipalRequest>()
      .auth?.userId;
    if (userId === undefined) {
      throw this.forbidden();
    }

    const held = await this.heldRoles(userId);
    if (!required.some((role) => held.includes(role))) {
      throw this.forbidden();
    }
    return true;
  }

  private async heldRoles(userId: string): Promise<RoleName[]> {
    try {
      return await this.roles.findRoleNames(userId);
    } catch (error) {
      if (error instanceof RolesUnavailableError) {
        throw new ServiceUnavailableException({
          code: 'service_unavailable',
          message:
            'The service is temporarily unavailable. Please retry later.',
        });
      }
      throw error;
    }
  }

  private forbidden(): ForbiddenException {
    return new ForbiddenException({
      code: 'forbidden',
      message: 'You do not have permission to perform this action.',
    });
  }
}
