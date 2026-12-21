import type { ValueOf } from '@/common/types';

export const READ_SCOPES = {
  SELF: 'self',
  FOREIGN: 'foreign',
} as const;

export type ReadScope = ValueOf<typeof READ_SCOPES>;

export const USERS_PERMISSION = 'users';

export const USERS_ACTIONS = {
  READ: 'read',
  READ_ANY: 'read_any',
  UPDATE: 'update',
  UPDATE_ANY: 'update_any',
  DELETE: 'delete',
  DELETE_ANY: 'delete_any',
  LIST: 'list',
} as const;

export const USERS_OPERATIONS = {
  PROFILE_READ: 'users.profile.read',
  PHOTO_READ: 'users.photo.read',
} as const;

export type UsersOperation = ValueOf<typeof USERS_OPERATIONS>;

export const READ_RATE_LIMITS: Readonly<Record<ReadScope, number>> = {
  [READ_SCOPES.SELF]: 120,
  [READ_SCOPES.FOREIGN]: 60,
};

export const READ_RATE_WINDOW_SEC = 60;

export function readScopeOf(
  targetUserId: string,
  actorUserId: string,
): ReadScope {
  return targetUserId === actorUserId ? READ_SCOPES.SELF : READ_SCOPES.FOREIGN;
}
