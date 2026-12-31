import { Injectable, Logger } from '@nestjs/common';
import { createHmac } from 'crypto';
import type { ValueOf } from '@/common/types';
import { ConfigService } from '@/core/config/config.service';
import type { UnavailableDependency } from './auth.errors';
import type { VerificationMethod } from './verification-method';
import type { SessionFailureCategory } from '../session/session.constants';

export const AUTH_AUDIT_EVENTS = {
  LOGIN_SUCCEEDED: 'auth.login.succeeded',
  LOGIN_FAILED: 'auth.login.failed',
  CHALLENGE_CREATED: 'auth.challenge.created',
  CHALLENGE_RESENT: 'auth.challenge.resent',
  CHALLENGE_DISPATCHED: 'auth.challenge.dispatched',
  CHALLENGE_CONFIRMED: 'auth.challenge.confirmed',
  CHALLENGE_INVALID: 'auth.challenge.invalid',
  CHALLENGE_EXPIRED: 'auth.challenge.expired',
  CHALLENGE_EXHAUSTED: 'auth.challenge.exhausted',
  CHALLENGE_COOLDOWN: 'auth.challenge.cooldown',
  REFRESH_SUCCEEDED: 'auth.refresh.succeeded',
  REFRESH_FAILED: 'auth.refresh.failed',
  LOGOUT: 'auth.logout',
  RATE_LIMITED: 'auth.rate_limited',
  ACCESS_DENIED: 'auth.access.denied',
  CSRF_REJECTED: 'auth.csrf.rejected',
  DEPENDENCY_UNAVAILABLE: 'auth.dependency.unavailable',
} as const;

export type AuthAuditEvent = ValueOf<typeof AUTH_AUDIT_EVENTS>;

export interface AuthAuditFields {
  userId?: string;
  email?: string;
  attemptId?: string;
  method?: VerificationMethod;
  reason?: string;
  category?: SessionFailureCategory;
  dependency?: UnavailableDependency;
  ip?: string;
  retryAfterSeconds?: number;
}

const EMAIL_ALIAS_LABEL = 'auth-audit-email-alias:v1';

type LoggedFields = Omit<AuthAuditFields, 'email'> & { emailAlias?: string };

@Injectable()
export class AuthAuditLogger {
  private readonly logger = new Logger('AuthAudit');
  private readonly aliasKey: Buffer;

  constructor(config: ConfigService) {
    this.aliasKey = createHmac('sha256', config.get('LOGIN_CHALLENGE_HMAC_KEY'))
      .update(EMAIL_ALIAS_LABEL)
      .digest();
  }

  record(event: AuthAuditEvent, fields: AuthAuditFields = {}): void {
    this.logger.log(JSON.stringify({ event, ...this.redact(fields) }));
  }

  aliasEmail(email: string): string {
    return createHmac('sha256', this.aliasKey)
      .update(email.trim().toLowerCase())
      .digest('hex')
      .slice(0, 32);
  }

  private redact(fields: AuthAuditFields): LoggedFields {
    const logged: LoggedFields = {
      userId: fields.userId,
      emailAlias:
        fields.email === undefined ? undefined : this.aliasEmail(fields.email),
      attemptId: fields.attemptId,
      method: fields.method,
      reason: fields.reason,
      category: fields.category,
      dependency: fields.dependency,
      ip: fields.ip,
      retryAfterSeconds: fields.retryAfterSeconds,
    };
    return Object.fromEntries(
      Object.entries(logged).filter(([, value]) => value !== undefined),
    ) as LoggedFields;
  }
}
