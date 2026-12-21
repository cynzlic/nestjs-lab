import { Inject, Injectable } from '@nestjs/common';
import {
  RBAC_POLICY_STORE_PORT,
  type RbacPolicyStorePort,
} from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  normalizePermissionAction,
  type PermissionAction,
} from '@/modules/rbac/domain/policies/permission.policy';
import { snapshotGrants } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';
import { RbacSnapshotService } from './rbac-snapshot.service';

export interface RbacDecisionRequest extends PermissionAction {
  readonly userId: string;
}

export interface RbacDecision {
  readonly allowed: boolean;
  readonly policyVersion: string;
}

const USER_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isRbacUserId(value: unknown): value is string {
  return typeof value === 'string' && USER_ID.test(value);
}

@Injectable()
export class RbacDecisionService {
  constructor(
    private readonly snapshots: RbacSnapshotService,
    @Inject(RBAC_POLICY_STORE_PORT)
    private readonly store: RbacPolicyStorePort,
  ) {}

  decide({
    userId,
    permission,
    action,
  }: RbacDecisionRequest): Promise<RbacDecision> {
    return this.authorize(userId, permission, action);
  }

  async authorize(
    userId: string,
    permission: string,
    action: string,
  ): Promise<RbacDecision> {
    const snapshot = await this.snapshots.current();
    const required = normalizePermissionAction(permission, action);
    if (required === null || !isRbacUserId(userId)) {
      return { allowed: false, policyVersion: snapshot.version };
    }
    const roleIds = await this.readRoleIds(userId);
    return {
      allowed: snapshotGrants(snapshot, roleIds, required),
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
