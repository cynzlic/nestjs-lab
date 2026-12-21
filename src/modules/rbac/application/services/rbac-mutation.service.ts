import { Inject, Injectable } from '@nestjs/common';
import { DataSource, QueryFailedError, type EntityManager } from 'typeorm';
import { isDatabaseUnavailableError } from '@/core/database/database-availability';
import type { RbacAdminActor } from '@/modules/rbac/application/commands/rbac-admin.command';
import {
  RBAC_AUDIT_EVENTS,
  RBAC_AUDIT_PORT,
  type RbacAuditPort,
} from '@/modules/rbac/application/ports/rbac-audit.port';
import {
  RBAC_CONFLICTS,
  RbacConflictError,
  RbacDomainError,
  RbacStoreUnavailableError,
  RbacValidationError,
  type RbacTarget,
} from '@/modules/rbac/domain/errors/rbac.errors';
import {
  bumpPolicyVersion,
  countActiveRbacManagers,
  lockPolicyVersion,
} from './rbac-policy-version';
import { RbacSnapshotService } from './rbac-snapshot.service';

export interface RbacMutation<T> {
  readonly targetType: RbacTarget;
  readonly guardManagers: boolean;
  readonly work: (manager: EntityManager) => Promise<RbacMutationResult<T>>;
}

export interface RbacMutationResult<T> {
  readonly targetId: string;
  readonly value: T;
}

const CONFLICT_CODES = new Set(['23505', '23503', '23001']);
const INVALID_INPUT_CODES = new Set(['22P02', '22001']);

function driverCode(driver: unknown): string | undefined {
  if (typeof driver !== 'object' || driver === null || !('code' in driver)) {
    return undefined;
  }
  return typeof driver.code === 'string' ? driver.code : undefined;
}

export function translateRbacStoreError(error: unknown): Error {
  if (error instanceof RbacDomainError) {
    return error;
  }
  if (isDatabaseUnavailableError(error)) {
    return new RbacStoreUnavailableError();
  }
  if (error instanceof QueryFailedError) {
    const code = driverCode(error.driverError as unknown);
    if (code !== undefined && CONFLICT_CODES.has(code)) {
      return new RbacConflictError(RBAC_CONFLICTS.CONSTRAINT);
    }
    if (code !== undefined && INVALID_INPUT_CODES.has(code)) {
      return new RbacValidationError('request');
    }
  }
  return error instanceof Error ? error : new RbacStoreUnavailableError();
}

export async function readRbacStore<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (error) {
    throw translateRbacStoreError(error);
  }
}

@Injectable()
export class RbacMutationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly snapshots: RbacSnapshotService,
    @Inject(RBAC_AUDIT_PORT)
    private readonly audit: RbacAuditPort,
  ) {}

  async run<T>(actor: RbacAdminActor, mutation: RbacMutation<T>): Promise<T> {
    const committed = await readRbacStore(() =>
      this.dataSource.transaction(async (manager) => {
        const previousVersion = await lockPolicyVersion(manager);
        const result = await mutation.work(manager);
        if (mutation.guardManagers) {
          await this.assertManagersRemain(manager);
        }
        const policyVersion = await bumpPolicyVersion(manager, previousVersion);
        return { result, previousVersion, policyVersion };
      }),
    );
    const base = {
      requestId: actor.requestId,
      actorUserId: actor.actorUserId,
      operation: actor.operation,
    };
    this.audit.record(RBAC_AUDIT_EVENTS.ADMIN_MUTATION, {
      ...base,
      targetType: mutation.targetType,
      targetId: committed.result.targetId,
      policyVersion: committed.policyVersion,
    });
    this.audit.record(RBAC_AUDIT_EVENTS.VERSION_BUMPED, {
      ...base,
      previousVersion: committed.previousVersion,
      policyVersion: committed.policyVersion,
    });
    await this.snapshots.current();
    return committed.result.value;
  }

  private async assertManagersRemain(manager: EntityManager): Promise<void> {
    if ((await countActiveRbacManagers(manager)) === 0) {
      throw new RbacConflictError(RBAC_CONFLICTS.LAST_ADMIN);
    }
  }
}
