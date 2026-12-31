import type { DataSource, EntityManager } from 'typeorm';
import { isDatabaseUnavailableError } from '@/core/database/database-availability';
import { RolesUnavailableError } from '@/modules/rbac';
import {
  ServiceUnavailableError,
  UNAVAILABLE_DEPENDENCIES,
} from './auth.errors';
import { AUTH_AUDIT_EVENTS, type AuthAuditLogger } from './auth-audit.logger';

function isDatabaseOutage(error: unknown): boolean {
  return (
    isDatabaseUnavailableError(error) || error instanceof RolesUnavailableError
  );
}

export async function guardDatabase<T>(
  operation: () => Promise<T>,
  audit?: AuthAuditLogger,
): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof ServiceUnavailableError) {
      audit?.record(AUTH_AUDIT_EVENTS.DEPENDENCY_UNAVAILABLE, {
        dependency: error.dependency,
      });
      throw error;
    }
    if (!isDatabaseOutage(error)) {
      throw error;
    }
    audit?.record(AUTH_AUDIT_EVENTS.DEPENDENCY_UNAVAILABLE, {
      dependency: UNAVAILABLE_DEPENDENCIES.DATABASE,
    });
    throw new ServiceUnavailableError(UNAVAILABLE_DEPENDENCIES.DATABASE);
  }
}

export function runInTransaction<T>(
  dataSource: DataSource,
  work: (manager: EntityManager) => Promise<T>,
  audit?: AuthAuditLogger,
): Promise<T> {
  return guardDatabase(() => dataSource.transaction(work), audit);
}
