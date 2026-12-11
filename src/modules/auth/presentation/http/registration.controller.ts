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
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { FastifyReply } from 'fastify';
import { RegistrationService } from '@auth/application/services/registration.service';
import { VerificationService } from '@auth/application/services/verification.service';
import {
  isConfirmationPending,
  type ActiveUserResult,
  type ConfirmationPendingResult,
  type RegistrationResult,
} from '@auth/application/services/registration.results';
import { RegisterUserCommand } from '@auth/application/commands/register-user.command';
import { VerifyRegistrationCodeCommand } from '@auth/application/commands/verify-registration-code.command';
import { VerifyRegistrationLinkCommand } from '@auth/application/commands/verify-registration-link.command';
import { ResendVerificationCommand } from '@auth/application/commands/resend-verification.command';
import { JoiValidationPipe } from './pipes/joi-validation.pipe';
import { AuthExceptionFilter } from './filters/auth-exception.filter';
import {
  confirmSchema,
  registerSchema,
  resendSchema,
  type ConfirmRequestBody,
  type RegisterRequestBody,
  type ResendRequestBody,
} from './schemas/registration.schema';

@Controller('auth/register')
@UseGuards(ThrottlerGuard)
@UseFilters(AuthExceptionFilter)
export class RegistrationController {
  constructor(
    private readonly registrationService: RegistrationService,
    private readonly verificationService: VerificationService,
  ) {}

  @Post()
  @Throttle({ default: { limit: 5, ttl: 60_000 } })
  async register(
    @Body(new JoiValidationPipe(registerSchema)) body: RegisterRequestBody,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<RegistrationResult> {
    const result = await this.registrationService.execute(
      new RegisterUserCommand(body.email, body.password),
    );
    reply.status(
      isConfirmationPending(result) ? HttpStatus.ACCEPTED : HttpStatus.CREATED,
    );
    return result;
  }

  @Post('confirm')
  @Throttle({ default: { limit: 10, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  async confirm(
    @Body(new JoiValidationPipe(confirmSchema)) body: ConfirmRequestBody,
  ): Promise<ActiveUserResult> {
    return 'token' in body
      ? this.verificationService.verifyLink(
          new VerifyRegistrationLinkCommand(body.token),
        )
      : this.verificationService.verifyCode(
          new VerifyRegistrationCodeCommand(body.attemptId, body.code),
        );
  }

  @Post('resend')
  @Throttle({ default: { limit: 5, ttl: 60_000 } })
  @HttpCode(HttpStatus.ACCEPTED)
  async resend(
    @Body(new JoiValidationPipe(resendSchema)) body: ResendRequestBody,
  ): Promise<ConfirmationPendingResult> {
    return this.verificationService.resend(
      new ResendVerificationCommand(body.email),
    );
  }
}
