import { Injectable, Logger } from '@nestjs/common';
import { createHmac } from 'crypto';
import { ConfigService } from '@/core/config/config.service';
import type {
  AuthAuditEvent,
  AuthAuditFields,
  AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';

const EMAIL_ALIAS_LABEL = 'auth-audit-email-alias:v1';

type LoggedFields = Omit<AuthAuditFields, 'email'> & { emailAlias?: string };

@Injectable()
export class StructuredAuthAuditLogger implements AuthAuditPort {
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
