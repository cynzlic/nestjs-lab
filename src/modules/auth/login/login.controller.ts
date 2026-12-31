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
import { LOGIN_IP_RATE_LIMIT } from '@auth/shared/rate-limits';
import { AuditedThrottlerGuard } from '@auth/guards/audited-throttler.guard';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { LoginConfirmation } from './login-confirmation';
import { LoginService } from './login.service';
import { LoginChallengeService } from './login-challenge.service';
import type { LoginChallengeResult } from './login.results';
import { AuthCookieService } from '@auth/session/auth-cookie.service';
import { AuthExceptionFilter } from '@auth/shared/auth-exception.filter';
import { CsrfGuard } from '@auth/guards/csrf.guard';
import { JoiValidationPipe } from '@/common/pipes/joi-validation.pipe';
import {
  loginConfirmSchema,
  loginResendSchema,
  loginSchema,
  type LoginConfirmRequestBody,
  type LoginRequestBody,
  type LoginResendRequestBody,
} from './login.schema';

@Controller('auth/login')
@UseGuards(AuditedThrottlerGuard, CsrfGuard)
@UseFilters(AuthExceptionFilter)
export class LoginController {
  constructor(
    private readonly loginService: LoginService,
    private readonly challengeService: LoginChallengeService,
    private readonly cookies: AuthCookieService,
  ) {}

  @Post()
  @Throttle({ default: LOGIN_IP_RATE_LIMIT })
  async login(
    @Body(new JoiValidationPipe(loginSchema)) body: LoginRequestBody,
    @Req() request: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<LoginChallengeResult | undefined> {
    const result = await this.loginService.login({
      email: body.email,
      password: body.password,
      ip: request.ip,
    });
    if (result.kind === 'session') {
      this.cookies.setSessionCookies(reply, result.tokens);
      reply.status(HttpStatus.NO_CONTENT);
      return undefined;
    }
    reply.status(HttpStatus.ACCEPTED);
    return result.challenge;
  }

  @Post('confirm')
  @HttpCode(HttpStatus.NO_CONTENT)
  async confirm(
    @Body(new JoiValidationPipe(loginConfirmSchema))
    body: LoginConfirmRequestBody,
    @Req() request: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<void> {
    const confirmation =
      'token' in body
        ? LoginConfirmation.withMagicLinkToken(body.token, request.ip)
        : LoginConfirmation.withCode(body.attemptId, body.code, request.ip);
    const tokens = await this.challengeService.confirm(confirmation);
    this.cookies.setSessionCookies(reply, tokens);
  }

  @Post('resend')
  @HttpCode(HttpStatus.ACCEPTED)
  resend(
    @Body(new JoiValidationPipe(loginResendSchema))
    body: LoginResendRequestBody,
    @Req() request: FastifyRequest,
  ): Promise<LoginChallengeResult> {
    return this.challengeService.resend({
      attemptId: body.attemptId,
      ip: request.ip,
    });
  }
}
