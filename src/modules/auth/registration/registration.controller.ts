import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { REGISTRATION_CONFIRM_RATE_LIMIT } from '@auth/shared/rate-limits';
import type { FastifyReply } from 'fastify';
import { RegistrationService } from './registration.service';
import { VerificationService } from './verification.service';
import {
  isConfirmationPending,
  type ActiveUserResult,
  type ConfirmationPendingResult,
  type RegistrationResult,
} from './registration.results';
import { JoiValidationPipe } from '@/common/pipes/joi-validation.pipe';
import { AuthExceptionFilter } from '@auth/shared/auth-exception.filter';
import { RegistrationThrottlerGuard } from './registration-throttler.guard';
import { RegistrationRateLimit } from './registration-rate-limit.decorator';
import {
  confirmSchema,
  registerSchema,
  resendSchema,
  type ConfirmRequestBody,
  type RegisterRequestBody,
  type ResendRequestBody,
} from './registration.schema';

@Controller('auth/register')
@UseGuards(RegistrationThrottlerGuard)
@UseFilters(AuthExceptionFilter)
export class RegistrationController {
  constructor(
    private readonly registrationService: RegistrationService,
    private readonly verificationService: VerificationService,
  ) {}

  @Post()
  @RegistrationRateLimit()
  async register(
    @Body(new JoiValidationPipe(registerSchema)) body: RegisterRequestBody,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<RegistrationResult> {
    const result = await this.registrationService.register({
      email: body.email,
      password: body.password,
    });
    reply.status(
      isConfirmationPending(result) ? HttpStatus.ACCEPTED : HttpStatus.CREATED,
    );
    return result;
  }

  @Post('confirm')
  @Throttle({ default: REGISTRATION_CONFIRM_RATE_LIMIT })
  @HttpCode(HttpStatus.OK)
  async confirm(
    @Body(new JoiValidationPipe(confirmSchema)) body: ConfirmRequestBody,
  ): Promise<ActiveUserResult> {
    return 'token' in body
      ? this.verificationService.verifyLink(body.token)
      : this.verificationService.verifyCode({
          attemptId: body.attemptId,
          code: body.code,
        });
  }

  @Post('resend')
  @RegistrationRateLimit()
  @HttpCode(HttpStatus.ACCEPTED)
  async resend(
    @Body(new JoiValidationPipe(resendSchema)) body: ResendRequestBody,
  ): Promise<ConfirmationPendingResult> {
    return this.verificationService.resend(body.email);
  }
}
