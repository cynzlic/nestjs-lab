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
import { REGISTRATION_CONFIRM_RATE_LIMIT } from '@auth/domain/policies/rate-limit.policy';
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
import { RegistrationThrottlerGuard } from './guards/registration-throttler.guard';
import { RegistrationRateLimit } from './decorators/registration-rate-limit.decorator';
import {
  confirmSchema,
  registerSchema,
  resendSchema,
  type ConfirmRequestBody,
  type RegisterRequestBody,
  type ResendRequestBody,
} from './schemas/registration.schema';
import { PublicOperation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';

@Controller('auth/register')
@UseGuards(RegistrationThrottlerGuard)
@UseFilters(AuthExceptionFilter)
export class RegistrationController {
  constructor(
    private readonly registrationService: RegistrationService,
    private readonly verificationService: VerificationService,
  ) {}

  @PublicOperation('auth.register')
  @Post()
  @RegistrationRateLimit()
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

  @PublicOperation('auth.register.confirm')
  @Post('confirm')
  @Throttle({ default: REGISTRATION_CONFIRM_RATE_LIMIT })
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

  @PublicOperation('auth.register.resend')
  @Post('resend')
  @RegistrationRateLimit()
  @HttpCode(HttpStatus.ACCEPTED)
  async resend(
    @Body(new JoiValidationPipe(resendSchema)) body: ResendRequestBody,
  ): Promise<ConfirmationPendingResult> {
    return this.verificationService.resend(
      new ResendVerificationCommand(body.email),
    );
  }
}
