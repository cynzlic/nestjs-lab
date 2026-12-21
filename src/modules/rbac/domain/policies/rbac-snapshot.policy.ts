import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  isPermissionSegment,
  type PermissionAction,
} from './permission.policy';

export interface RbacPermissionRecord {
  readonly id: string;
  readonly name: string;
  readonly actions: readonly string[];
}

export interface RbacGrantRecord {
  readonly roleId: string;
  readonly permissionId: string;
  readonly allActions: boolean;
  readonly actions: readonly string[];
}

export interface RbacPolicyData {
  readonly roleIds: readonly string[];
  readonly permissions: readonly RbacPermissionRecord[];
  readonly grants: readonly RbacGrantRecord[];
}

export interface RbacPermissionGrant {
  readonly allActions: boolean;
  readonly actions: ReadonlySet<string>;
}

export interface RbacSnapshot {
  readonly version: string;
  readonly actionsByPermission: ReadonlyMap<string, ReadonlySet<string>>;
  readonly grantsByRole: ReadonlyMap<
    string,
    ReadonlyMap<string, RbacPermissionGrant>
  >;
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

function invalid(): never {
  throw new RbacPolicyUnavailableError('invalid_policy');
}

function indexPermissions(
  permissions: readonly RbacPermissionRecord[],
): Map<string, { name: string; actions: Set<string> }> {
  const byId = new Map<string, { name: string; actions: Set<string> }>();
  const names = new Set<string>();
  for (const { id, name, actions } of permissions) {
    if (!isPermissionSegment(name) || names.has(name) || byId.has(id)) {
      invalid();
    }
    if (!actions.every((action) => isPermissionSegment(action))) {
      invalid();
    }
    names.add(name);
    byId.set(id, { name, actions: new Set(actions) });
  }
  return byId;
}

function toPermissionGrant(
  grant: RbacGrantRecord,
  declared: ReadonlySet<string>,
): RbacPermissionGrant {
  if (grant.allActions) {
    return grant.actions.length === 0
      ? { allActions: true, actions: new Set() }
      : invalid();
  }
  if (
    grant.actions.length === 0 ||
    !grant.actions.every((action) => declared.has(action))
  ) {
    invalid();
  }
  return { allActions: false, actions: new Set(grant.actions) };
}

export function buildRbacSnapshot(
  version: string,
  data: RbacPolicyData,
): RbacSnapshot {
  const roles = new Set(data.roleIds);
  const permissions = indexPermissions(data.permissions);
  const grantsByRole = new Map<string, Map<string, RbacPermissionGrant>>();
  for (const grant of data.grants) {
    const permission = permissions.get(grant.permissionId);
    if (!roles.has(grant.roleId) || permission === undefined) {
      invalid();
    }
    const byPermission =
      grantsByRole.get(grant.roleId) ?? new Map<string, RbacPermissionGrant>();
    if (byPermission.has(permission.name)) {
      invalid();
    }
    byPermission.set(
      permission.name,
      toPermissionGrant(grant, permission.actions),
    );
    grantsByRole.set(grant.roleId, byPermission);
  }
  const actionsByPermission = new Map(
    [...permissions.values()].map(({ name, actions }) => [name, actions]),
  );
  return Object.freeze({ version, actionsByPermission, grantsByRole });
}

export function snapshotGrants(
  snapshot: RbacSnapshot,
  roleIds: readonly string[],
  required: PermissionAction,
): boolean {
  const declared = snapshot.actionsByPermission.get(required.permission);
  if (declared === undefined || !declared.has(required.action)) {
    return false;
  }
  return roleIds.some((roleId) => {
    const grant = snapshot.grantsByRole.get(roleId)?.get(required.permission);
    return (
      grant !== undefined &&
      (grant.allActions || grant.actions.has(required.action))
    );
  });
}
