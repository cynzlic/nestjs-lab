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
  isNewerPolicyVersion,
  isPolicyVersion,
  type RbacSnapshot,
} from '@/modules/rbac/domain/policies/rbac-snapshot.policy';

export const SNAPSHOT_LOAD_ATTEMPTS = 3;

interface PendingLoad {
  version: string;
  promise: Promise<RbacSnapshot>;
}

@Injectable()
export class RbacSnapshotService {
  private snapshot: RbacSnapshot | null = null;
  private pending: PendingLoad | null = null;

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
      if (this.snapshot?.version === version) {
        return this.snapshot;
      }
      return await this.reload(version);
    } catch (error) {
      const reason =
        error instanceof RbacPolicyUnavailableError
          ? error.reason
          : 'store_failure';
      this.audit.record(RBAC_AUDIT_EVENTS.SNAPSHOT_FAILED, { reason });
      throw error;
    }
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
    }
    throw new RbacPolicyUnavailableError('snapshot_unstable');
  }

  private swap(candidate: RbacSnapshot): RbacSnapshot {
    if (isNewerPolicyVersion(candidate.version, this.snapshot?.version)) {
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
