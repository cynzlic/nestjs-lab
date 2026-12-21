import { Inject, Injectable } from '@nestjs/common';
import {
  RBAC_POLICY_STORE_PORT,
  type RbacPolicyStorePort,
} from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import type { PermissionAction } from '@/modules/rbac/domain/policies/permission.policy';
import { snapshotGrants } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';
import { RbacSnapshotService } from './rbac-snapshot.service';

export interface RbacDecisionRequest extends PermissionAction {
  readonly userId: string;
}

export interface RbacDecision {
  readonly allowed: boolean;
  readonly policyVersion: string;
}

@Injectable()
export class RbacDecisionService {
  constructor(
    private readonly snapshots: RbacSnapshotService,
    @Inject(RBAC_POLICY_STORE_PORT)
    private readonly store: RbacPolicyStorePort,
  ) {}

  async decide({
    userId,
    permission,
    action,
  }: RbacDecisionRequest): Promise<RbacDecision> {
    const snapshot = await this.snapshots.current();
    const roleIds = await this.readRoleIds(userId);
    return {
      allowed: snapshotGrants(snapshot, roleIds, { permission, action }),
      policyVersion: snapshot.version,
    };
  }

  private async readRoleIds(userId: string): Promise<readonly string[]> {
    try {
      return await this.store.readUserRoleIds(userId);
    } catch {
      throw new RbacPolicyUnavailableError('role_lookup_failure');
    }
  }
}
