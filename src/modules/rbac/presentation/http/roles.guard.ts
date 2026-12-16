import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { RoleName } from '@/modules/rbac/domain/entities/role.entity';
import { RoleQueryService } from '@/modules/rbac/application/services/role-query.service';
import { REQUIRED_ROLES_KEY } from './require-roles.decorator';

interface PrincipalRequest {
  auth?: { userId: string };
}

@Injectable()
export class RolesGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly roles: RoleQueryService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const required = this.reflector.getAllAndOverride<RoleName[] | undefined>(
      REQUIRED_ROLES_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!required || required.length === 0) {
      return true;
    }

    const userId = context.switchToHttp().getRequest<PrincipalRequest>()
      .auth?.userId;
    if (userId === undefined) {
      throw this.forbidden();
    }

    const held = await this.roles.findRoleNames(userId);
    if (!required.some((role) => held.includes(role))) {
      throw this.forbidden();
    }
    return true;
  }

  private forbidden(): ForbiddenException {
    return new ForbiddenException({
      code: 'forbidden',
      message: 'You do not have permission to perform this action.',
    });
  }
}
