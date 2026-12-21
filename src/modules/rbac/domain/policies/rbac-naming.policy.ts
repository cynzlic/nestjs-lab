import { RbacValidationError } from '@/modules/rbac/domain/errors/rbac.errors';
import { isPermissionSegment } from './permission.policy';

export const MAX_DESCRIPTION_LENGTH = 500;
export const RBAC_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isRbacId(value: unknown): value is string {
  return typeof value === 'string' && RBAC_ID_PATTERN.test(value);
}
export const MAX_PERMISSION_ACTIONS = 64;

export function normalizeRbacName(value: unknown, field = 'name'): string {
  const normalized =
    typeof value === 'string' ? value.trim().toLowerCase() : undefined;
  if (!isPermissionSegment(normalized)) {
    throw new RbacValidationError(field);
  }
  return normalized;
}

export function normalizeDescription(value: unknown): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string') {
    throw new RbacValidationError('description');
  }
  const trimmed = value.trim();
  if (trimmed.length > MAX_DESCRIPTION_LENGTH) {
    throw new RbacValidationError('description');
  }
  return trimmed.length === 0 ? null : trimmed;
}

export function normalizeActionList(
  values: readonly unknown[],
  field = 'actions',
): string[] {
  if (values.length > MAX_PERMISSION_ACTIONS) {
    throw new RbacValidationError(field);
  }
  const actions = values.map((value) => normalizeRbacName(value, field));
  if (new Set(actions).size !== actions.length) {
    throw new RbacValidationError(field);
  }
  return actions.sort();
}

export function normalizePermissionActions(values: unknown): string[] {
  if (!Array.isArray(values) || values.length === 0) {
    throw new RbacValidationError('actions');
  }
  return normalizeActionList(values);
}

export function assertUniqueIds(values: readonly string[], field: string) {
  if (new Set(values).size !== values.length) {
    throw new RbacValidationError(field);
  }
}
