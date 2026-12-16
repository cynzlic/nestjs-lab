import {
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import type {} from '@fastify/cookie';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { ROLES } from '@/modules/rbac/domain/entities/role.entity';
import { RequireRoles } from '@/modules/rbac/presentation/http/require-roles.decorator';
import { RolesGuard } from '@/modules/rbac/presentation/http/roles.guard';
import {
  CurrentUserService,
  type CurrentUserProfile,
} from '@auth/application/services/current-user.service';
import { SessionLifecycleService } from '@auth/application/services/session-lifecycle.service';
import { SESSION_COOKIES } from '@auth/domain/policies/session.policy';
import { REFRESH_IP_RATE_LIMIT } from '@auth/domain/policies/rate-limit.policy';
import { AuthCookieService } from './cookies/auth-cookie.service';
import { AuthExceptionFilter } from './filters/auth-exception.filter';
import { AccessTokenGuard } from './guards/access-token.guard';
import { AuditedThrottlerGuard } from './guards/audited-throttler.guard';
import { CsrfGuard } from './guards/csrf.guard';
import { CurrentUserId } from './decorators/current-user-id.decorator';

@Controller('auth')
@UseFilters(AuthExceptionFilter)
export class SessionController {
  constructor(
    private readonly currentUser: CurrentUserService,
    private readonly lifecycle: SessionLifecycleService,
    private readonly cookies: AuthCookieService,
  ) {}

  @Get('me')
  @UseGuards(AccessTokenGuard, RolesGuard)
  @RequireRoles(ROLES.USER)
  me(@CurrentUserId() userId: string): Promise<CurrentUserProfile> {
    return this.currentUser.getProfile(userId);
  }

  @Post('refresh')
  @HttpCode(HttpStatus.NO_CONTENT)
  @UseGuards(AuditedThrottlerGuard, CsrfGuard)
  @Throttle({ default: REFRESH_IP_RATE_LIMIT })
  async refresh(
    @Req() request: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<void> {
    const tokens = await this.lifecycle.refresh(
      request.cookies?.[SESSION_COOKIES.REFRESH],
      { ip: request.ip },
    );
    this.cookies.setSessionCookies(reply, tokens);
  }

  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  @UseGuards(CsrfGuard)
  logout(
    @Req() request: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): void {
    this.cookies.clearSessionCookies(reply);
    this.lifecycle.logout({ ip: request.ip });
  }
}
