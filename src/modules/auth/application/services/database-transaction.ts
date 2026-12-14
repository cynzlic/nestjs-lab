import type { DataSource, EntityManager } from 'typeorm';
import { isDatabaseUnavailableError } from '@/core/database/database-availability';
import {
  ServiceUnavailableError,
  UNAVAILABLE_DEPENDENCIES,
} from '@auth/domain/errors/auth.errors';

export async function runInTransaction<T>(
  dataSource: DataSource,
  work: (manager: EntityManager) => Promise<T>,
): Promise<T> {
  try {
    return await dataSource.transaction(work);
  } catch (error) {
    if (isDatabaseUnavailableError(error)) {
      throw new ServiceUnavailableError(UNAVAILABLE_DEPENDENCIES.DATABASE);
    }
    throw error;
  }
}
