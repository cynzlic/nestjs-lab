import { Injectable, Logger } from '@nestjs/common';
import type {
  RbacAuditEvent,
  RbacAuditFields,
  RbacAuditPort,
} from '@/modules/rbac/application/ports/rbac-audit.port';

const LOGGED_FIELDS = [
  'requestId',
  'actorUserId',
  'operation',
  'method',
  'route',
  'targetType',
  'targetId',
  'status',
  'code',
  'reason',
  'policyVersion',
  'previousVersion',
  'assignedUsers',
] as const satisfies readonly (keyof RbacAuditFields)[];

const MAX_VALUE_LENGTH = 128;
const SAFE_CHARACTERS = /[^A-Za-z0-9 ._:/@{}-]/g;

export function sanitizeRbacAuditValue(value: string): string {
  return value.replace(SAFE_CHARACTERS, '').slice(0, MAX_VALUE_LENGTH);
}

@Injectable()
export class StructuredRbacAuditLogger implements RbacAuditPort {
  private readonly logger = new Logger('RbacAudit');

  record(event: RbacAuditEvent, fields: RbacAuditFields = {}): void {
    const logged: Record<string, string | number> = { event };
    for (const key of LOGGED_FIELDS) {
      const value: unknown = fields[key];
      if (typeof value === 'string') {
        logged[key] = sanitizeRbacAuditValue(value);
      } else if (typeof value === 'number' && Number.isFinite(value)) {
        logged[key] = value;
      }
    }
    try {
      this.logger.log(JSON.stringify(logged));
    } catch {
      return;
    }
  }
}
