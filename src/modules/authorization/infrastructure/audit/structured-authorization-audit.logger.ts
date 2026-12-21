import { Inject, Injectable, Logger } from '@nestjs/common';
import {
  AUDIT_SINK_PORT,
  type AuditSinkPort,
} from '@/modules/authorization/application/ports/audit-sink.port';
import type {
  AuthorizationAuditEvent,
  AuthorizationAuditFields,
  AuthorizationAuditPort,
} from '@/modules/authorization/application/ports/authorization-audit.port';
import { AuditChannelHealthService } from '@/modules/authorization/application/services/audit-channel-health.service';

const LOGGED_FIELDS = [
  'requestId',
  'actorUserId',
  'operation',
  'permission',
  'action',
  'policyVersion',
  'decision',
  'resourceId',
  'dependency',
  'defect',
  'route',
] as const satisfies readonly (keyof AuthorizationAuditFields)[];

const MAX_VALUE_LENGTH = 128;
const TOKEN_LIKE = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
const REDACTED = '[redacted]';

function isControlCharacter(char: string): boolean {
  const code = char.charCodeAt(0);
  return code < 0x20 || code === 0x7f;
}

export function sanitizeAuditValue(value: string): string {
  if (TOKEN_LIKE.test(value)) {
    return REDACTED;
  }
  return Array.from(value)
    .filter((char) => !isControlCharacter(char))
    .join('')
    .slice(0, MAX_VALUE_LENGTH);
}

@Injectable()
export class StructuredAuthorizationAuditLogger implements AuthorizationAuditPort {
  private readonly fallback = new Logger('AuthorizationAuditFallback');

  constructor(
    @Inject(AUDIT_SINK_PORT)
    private readonly sink: AuditSinkPort,
    private readonly health: AuditChannelHealthService,
  ) {}

  record(
    event: AuthorizationAuditEvent,
    fields: AuthorizationAuditFields = {},
  ): void {
    const line = JSON.stringify({ event, ...this.redact(fields) });
    try {
      this.sink.write(line);
      this.health.markSuccess();
    } catch {
      this.health.markFailure();
      this.reportLocally(event);
    }
  }

  private reportLocally(event: AuthorizationAuditEvent): void {
    try {
      this.fallback.error(`audit sink write failed event=${event}`);
    } catch {
      return;
    }
  }

  private redact(fields: AuthorizationAuditFields): Record<string, string> {
    const logged: Record<string, string> = {};
    for (const key of LOGGED_FIELDS) {
      const value: unknown = fields[key];
      if (typeof value === 'string') {
        logged[key] = sanitizeAuditValue(value);
      }
    }
    return logged;
  }
}
