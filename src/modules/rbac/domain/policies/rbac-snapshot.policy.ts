import { permissionKey, type PermissionAction } from './permission.policy';

export interface RbacGrant extends PermissionAction {
  readonly roleId: string;
}

export interface RbacSnapshot {
  readonly version: string;
  readonly grantsByRole: ReadonlyMap<string, ReadonlySet<string>>;
}

const POLICY_VERSION = /^\d{1,19}$/;

export function isPolicyVersion(value: unknown): value is string {
  return typeof value === 'string' && POLICY_VERSION.test(value);
}

export function isNewerPolicyVersion(
  candidate: string,
  current: string | undefined,
): boolean {
  return current === undefined || BigInt(candidate) > BigInt(current);
}

export function buildRbacSnapshot(
  version: string,
  grants: readonly RbacGrant[],
): RbacSnapshot {
  const grantsByRole = new Map<string, Set<string>>();
  for (const grant of grants) {
    const keys = grantsByRole.get(grant.roleId) ?? new Set<string>();
    keys.add(permissionKey(grant));
    grantsByRole.set(grant.roleId, keys);
  }
  return Object.freeze({ version, grantsByRole });
}

export function snapshotGrants(
  snapshot: RbacSnapshot,
  roleIds: readonly string[],
  required: PermissionAction,
): boolean {
  const key = permissionKey(required);
  return roleIds.some((roleId) => snapshot.grantsByRole.get(roleId)?.has(key));
}
