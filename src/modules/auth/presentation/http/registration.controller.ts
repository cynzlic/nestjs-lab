import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { RegistrationService } from '@auth/application/services/registration.service';
import { VerificationService } from '@auth/application/services/verification.service';
import { RegisterUserCommand } from '@auth/application/commands/register-user.command';
import { VerifyRegistrationCodeCommand } from '@auth/application/commands/verify-registration-code.command';
import { VerifyRegistrationLinkCommand } from '@auth/application/commands/verify-registration-link.command';
import { JoiValidationPipe } from './pipes/joi-validation.pipe';
import { AuthExceptionFilter } from './filters/auth-exception.filter';
import {
  registerSchema,
  verifyCodeSchema,
  verifyLinkSchema,
} from './schemas/registration.schema';

interface RegisterBody {
  email: string;
  password: string;
}

interface VerifyCodeBody {
  attemptId: string;
  code: string;
}

interface VerifyLinkBody {
  token: string;
}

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
  @HttpCode(HttpStatus.CREATED)
  async register(
    @Body(new JoiValidationPipe<RegisterBody>(registerSchema))
    body: RegisterBody,
  ) {
    return this.registrationService.execute(
      new RegisterUserCommand(body.email, body.password),
    );
  }

  @Post('verify-code')
  @Throttle({ default: { limit: 10, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  async verifyCode(
    @Body(new JoiValidationPipe<VerifyCodeBody>(verifyCodeSchema))
    body: VerifyCodeBody,
  ) {
    return this.verificationService.verifyCode(
      new VerifyRegistrationCodeCommand(body.attemptId, body.code),
    );
  }

  @Post('verify-link')
  @Throttle({ default: { limit: 10, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  async verifyLink(
    @Body(new JoiValidationPipe<VerifyLinkBody>(verifyLinkSchema))
    body: VerifyLinkBody,
  ) {
    return this.verificationService.verifyLink(
      new VerifyRegistrationLinkCommand(body.token),
    );
  }
}
