import { Injectable, Logger } from '@nestjs/common';
import { sanitizeAuditValue } from '@/modules/authorization/infrastructure/audit/structured-authorization-audit.logger';
import type {
  UsersAuditEvent,
  UsersAuditFields,
  UsersAuditPort,
} from '@/modules/users/application/ports/users-audit.port';

const LOGGED_STRING_FIELDS = [
  'requestId',
  'actorUserId',
  'operation',
  'scope',
  'targetUserId',
  'outcome',
  'route',
  'permission',
  'dependency',
] as const satisfies readonly (keyof UsersAuditFields)[];

@Injectable()
export class StructuredUsersAuditLogger implements UsersAuditPort {
  private readonly logger = new Logger('UsersAudit');

  record(event: UsersAuditEvent, fields: UsersAuditFields = {}): void {
    try {
      this.logger.log(JSON.stringify({ event, ...this.redact(fields) }));
    } catch {
      return;
    }
  }

  private redact(fields: UsersAuditFields): Record<string, string | number> {
    const logged: Record<string, string | number> = {};
    for (const key of LOGGED_STRING_FIELDS) {
      const value: unknown = fields[key];
      if (typeof value === 'string') {
        logged[key] = sanitizeAuditValue(value);
      }
    }
    if (
      typeof fields.durationMs === 'number' &&
      Number.isFinite(fields.durationMs)
    ) {
      logged.durationMs = Math.round(fields.durationMs);
    }
    return logged;
  }
}
