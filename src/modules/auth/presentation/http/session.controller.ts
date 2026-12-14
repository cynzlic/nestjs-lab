import { Controller, Get, UseFilters, UseGuards } from '@nestjs/common';
import { ROLES } from '@/modules/rbac/domain/entities/role.entity';
import { RequireRoles } from '@/modules/rbac/presentation/http/require-roles.decorator';
import { RolesGuard } from '@/modules/rbac/presentation/http/roles.guard';
import {
  CurrentUserService,
  type CurrentUserProfile,
} from '@auth/application/services/current-user.service';
import { AuthExceptionFilter } from './filters/auth-exception.filter';
import { AccessTokenGuard } from './guards/access-token.guard';
import { CurrentUserId } from './decorators/current-user-id.decorator';

@Controller('auth')
@UseFilters(AuthExceptionFilter)
export class SessionController {
  constructor(private readonly currentUser: CurrentUserService) {}

  @Get('me')
  @UseGuards(AccessTokenGuard, RolesGuard)
  @RequireRoles(ROLES.USER)
  me(@CurrentUserId() userId: string): Promise<CurrentUserProfile> {
    return this.currentUser.getProfile(userId);
  }
}
