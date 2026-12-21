import { Inject, Injectable } from '@nestjs/common';
import {
  RBAC_AUDIT_EVENTS,
  RBAC_AUDIT_PORT,
  type RbacAuditPort,
} from '@/modules/rbac/application/ports/rbac-audit.port';
import {
  RBAC_POLICY_STORE_PORT,
  type RbacPolicyStorePort,
} from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  buildRbacSnapshot,
  isPolicyVersion,
  type RbacSnapshot,
} from '@/modules/rbac/domain/policies/rbac-snapshot.policy';

export const SNAPSHOT_LOAD_ATTEMPTS = 3;
export const SNAPSHOT_FAILURE_AUDIT_INTERVAL_MS = 60_000;

interface PendingLoad {
  version: string;
  promise: Promise<RbacSnapshot>;
}

@Injectable()
export class RbacSnapshotService {
  private snapshot: RbacSnapshot | null = null;
  private pending: PendingLoad | null = null;
  private latestObserved: string | null = null;
  private failing = false;
  private lastFailureAuditAt = 0;

  constructor(
    @Inject(RBAC_POLICY_STORE_PORT)
    private readonly store: RbacPolicyStorePort,
    @Inject(RBAC_AUDIT_PORT)
    private readonly audit: RbacAuditPort,
  ) {}

  isLoaded(): boolean {
    return this.snapshot !== null;
  }

  async current(): Promise<RbacSnapshot> {
    try {
      const version = await this.readVersion();
      this.latestObserved = version;
      const snapshot =
        this.snapshot?.version === version
          ? this.snapshot
          : await this.reload(version);
      this.failing = false;
      return snapshot;
    } catch (error) {
      this.reportFailure(error);
      throw error;
    }
  }

  private reportFailure(error: unknown): void {
    const now = Date.now();
    if (
      this.failing &&
      now - this.lastFailureAuditAt < SNAPSHOT_FAILURE_AUDIT_INTERVAL_MS
    ) {
      return;
    }
    this.failing = true;
    this.lastFailureAuditAt = now;
    const reason =
      error instanceof RbacPolicyUnavailableError
        ? error.reason
        : 'store_failure';
    this.audit.record(RBAC_AUDIT_EVENTS.SNAPSHOT_FAILED, { reason });
  }

  private reload(version: string): Promise<RbacSnapshot> {
    if (this.pending?.version === version) {
      return this.pending.promise;
    }
    const promise = this.load(version).finally(() => {
      if (this.pending?.promise === promise) {
        this.pending = null;
      }
    });
    this.pending = { version, promise };
    return promise;
  }

  private async load(expectedVersion: string): Promise<RbacSnapshot> {
    let version = expectedVersion;
    for (let attempt = 0; attempt < SNAPSHOT_LOAD_ATTEMPTS; attempt += 1) {
      const data = await this.guard(() => this.store.readPolicy());
      const confirmed = await this.readVersion();
      if (confirmed === version) {
        return this.swap(buildRbacSnapshot(version, data));
      }
      version = confirmed;
      this.latestObserved = confirmed;
    }
    throw new RbacPolicyUnavailableError('snapshot_unstable');
  }

  private swap(candidate: RbacSnapshot): RbacSnapshot {
    if (
      candidate.version === this.latestObserved &&
      candidate.version !== this.snapshot?.version
    ) {
      this.snapshot = candidate;
      this.audit.record(RBAC_AUDIT_EVENTS.SNAPSHOT_RELOADED, {
        policyVersion: candidate.version,
      });
    }
    return candidate;
  }

  private async readVersion(): Promise<string> {
    const version = await this.guard(() => this.store.readVersion());
    if (!isPolicyVersion(version)) {
      throw new RbacPolicyUnavailableError('invalid_version');
    }
    return version;
  }

  private async guard<T>(read: () => Promise<T>): Promise<T> {
    try {
      return await read();
    } catch (error) {
      if (error instanceof RbacPolicyUnavailableError) {
        throw error;
      }
      throw new RbacPolicyUnavailableError('store_failure');
    }
  }
}
