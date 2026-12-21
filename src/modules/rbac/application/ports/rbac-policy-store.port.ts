import type { RbacGrant } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';

export const RBAC_POLICY_STORE_PORT = Symbol('RBAC_POLICY_STORE_PORT');

export interface RbacPolicyStorePort {
  readVersion(): Promise<string>;
  readGrants(): Promise<readonly RbacGrant[]>;
  readUserRoleIds(userId: string): Promise<readonly string[]>;
}
