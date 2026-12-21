import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { LOGIN_IP_RATE_LIMIT } from '@auth/domain/policies/rate-limit.policy';
import { AuditedThrottlerGuard } from './guards/audited-throttler.guard';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { LoginCommand } from '@auth/application/commands/login.command';
import { ConfirmLoginCommand } from '@auth/application/commands/confirm-login.command';
import { ResendLoginChallengeCommand } from '@auth/application/commands/resend-login-challenge.command';
import { LoginService } from '@auth/application/services/login.service';
import { LoginChallengeService } from '@auth/application/services/login-challenge.service';
import type { LoginChallengeResult } from '@auth/application/services/login.results';
import { AuthCookieService } from './cookies/auth-cookie.service';
import { AuthExceptionFilter } from './filters/auth-exception.filter';
import { CsrfGuard } from './guards/csrf.guard';
import { JoiValidationPipe } from './pipes/joi-validation.pipe';
import {
  loginConfirmSchema,
  loginResendSchema,
  loginSchema,
  type LoginConfirmRequestBody,
  type LoginRequestBody,
  type LoginResendRequestBody,
} from './schemas/login.schema';
import { PublicOperation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';

@Controller('auth/login')
@UseGuards(AuditedThrottlerGuard, CsrfGuard)
@UseFilters(AuthExceptionFilter)
export class LoginController {
  constructor(
    private readonly loginService: LoginService,
    private readonly challengeService: LoginChallengeService,
    private readonly cookies: AuthCookieService,
  ) {}

  @PublicOperation('auth.login')
  @Post()
  @Throttle({ default: LOGIN_IP_RATE_LIMIT })
  async login(
    @Body(new JoiValidationPipe(loginSchema)) body: LoginRequestBody,
    @Req() request: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<LoginChallengeResult | undefined> {
    const result = await this.loginService.execute(
      new LoginCommand(body.email, body.password, request.ip),
    );
    if (result.kind === 'session') {
      this.cookies.setSessionCookies(reply, result.tokens);
      reply.status(HttpStatus.NO_CONTENT);
      return undefined;
    }
    reply.status(HttpStatus.ACCEPTED);
    return result.challenge;
  }

  @PublicOperation('auth.login.confirm')
  @Post('confirm')
  @HttpCode(HttpStatus.NO_CONTENT)
  async confirm(
    @Body(new JoiValidationPipe(loginConfirmSchema))
    body: LoginConfirmRequestBody,
    @Req() request: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<void> {
    const command =
      'token' in body
        ? ConfirmLoginCommand.withMagicLinkToken(body.token, request.ip)
        : ConfirmLoginCommand.withCode(body.attemptId, body.code, request.ip);
    const tokens = await this.challengeService.confirm(command);
    this.cookies.setSessionCookies(reply, tokens);
  }

  @PublicOperation('auth.login.resend')
  @Post('resend')
  @HttpCode(HttpStatus.ACCEPTED)
  resend(
    @Body(new JoiValidationPipe(loginResendSchema))
    body: LoginResendRequestBody,
    @Req() request: FastifyRequest,
  ): Promise<LoginChallengeResult> {
    return this.challengeService.resend(
      new ResendLoginChallengeCommand(body.attemptId, request.ip),
    );
  }
}
