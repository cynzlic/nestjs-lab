export interface PermissionAction {
  readonly permission: string;
  readonly action: string;
}

export const RBAC_NAME_PATTERN = /^[a-z][a-z0-9._-]{0,63}$/;
const SEPARATOR = '@';

export const RBAC_MANAGE: PermissionAction = {
  permission: 'rbac',
  action: 'manage',
};

export function isPermissionSegment(value: unknown): value is string {
  return typeof value === 'string' && RBAC_NAME_PATTERN.test(value);
}

export function parsePermissionAction(value: unknown): PermissionAction | null {
  if (typeof value !== 'string') {
    return null;
  }
  const parts = value.split(SEPARATOR);
  if (parts.length !== 2) {
    return null;
  }
  const [permission, action] = parts;
  if (!isPermissionSegment(permission) || !isPermissionSegment(action)) {
    return null;
  }
  return { permission, action };
}

export function normalizePermissionAction(
  permission: unknown,
  action: unknown,
): PermissionAction | null {
  if (typeof permission !== 'string' || typeof action !== 'string') {
    return null;
  }
  const normalized = {
    permission: permission.trim().toLowerCase(),
    action: action.trim().toLowerCase(),
  };
  return isPermissionSegment(normalized.permission) &&
    isPermissionSegment(normalized.action)
    ? normalized
    : null;
}

export function permissionKey({
  permission,
  action,
}: PermissionAction): string {
  return `${permission}${SEPARATOR}${action}`;
}
