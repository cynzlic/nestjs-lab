import { type ExecutionContext, Inject, Injectable } from '@nestjs/common';
import { ThrottlerGuard, type ThrottlerLimitDetail } from '@nestjs/throttler';
import type { FastifyRequest } from 'fastify';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';

@Injectable()
export class AuditedThrottlerGuard extends ThrottlerGuard {
  @Inject(AUTH_AUDIT_PORT)
  private readonly audit!: AuthAuditPort;

  protected async throwThrottlingException(
    context: ExecutionContext,
    detail: ThrottlerLimitDetail,
  ): Promise<void> {
    const request = context.switchToHttp().getRequest<FastifyRequest>();
    this.audit.record(AUTH_AUDIT_EVENTS.RATE_LIMITED, {
      reason: 'ip_limit',
      ip: request.ip,
      retryAfterSeconds: detail.timeToBlockExpire,
    });
    return super.throwThrottlingException(context, detail);
  }
}
