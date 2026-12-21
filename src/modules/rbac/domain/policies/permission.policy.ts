export interface PermissionAction {
  readonly permission: string;
  readonly action: string;
}

const SEGMENT = /^[a-z][a-z0-9_]{0,63}$/;
const SEPARATOR = '@';

export function isPermissionSegment(value: unknown): value is string {
  return typeof value === 'string' && SEGMENT.test(value);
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

export function permissionKey({
  permission,
  action,
}: PermissionAction): string {
  return `${permission}${SEPARATOR}${action}`;
}
