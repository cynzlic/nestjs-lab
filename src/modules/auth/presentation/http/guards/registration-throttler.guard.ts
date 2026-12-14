import { Inject, Injectable } from '@nestjs/common';
import type { ThrottlerRequest } from '@nestjs/throttler';
import { ConfigService } from '@/core/config/config.service';
import { REGISTRATION_RATE_LIMIT_KEY } from '../decorators/registration-rate-limit.decorator';
import { AuditedThrottlerGuard } from './audited-throttler.guard';

@Injectable()
export class RegistrationThrottlerGuard extends AuditedThrottlerGuard {
  @Inject(ConfigService)
  private readonly config!: ConfigService;

  protected handleRequest(requestProps: ThrottlerRequest): Promise<boolean> {
    const { context } = requestProps;
    const configured = this.reflector.getAllAndOverride<boolean | undefined>(
      REGISTRATION_RATE_LIMIT_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!configured) {
      return super.handleRequest(requestProps);
    }
    const ttl = Number(this.config.get('REGISTRATION_RATE_TTL_MS'));
    return super.handleRequest({
      ...requestProps,
      limit: Number(this.config.get('REGISTRATION_RATE_LIMIT')),
      ttl,
      blockDuration: ttl,
    });
  }
}
