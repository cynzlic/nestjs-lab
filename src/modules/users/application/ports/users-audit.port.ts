import type { ValueOf } from '@/common/types';
import type { ReadScope } from '@/modules/users/domain/policies/user-read.policy';

export const USERS_AUDIT_PORT = Symbol('USERS_AUDIT_PORT');

export const USERS_AUDIT_EVENTS = {
  READ_ALLOWED: 'users.read.allowed',
  PERMISSION_DENIED: 'users.permission.denied',
  NOT_FOUND: 'users.read.not_found',
  RATE_LIMITED: 'users.read.rate_limited',
  UNAVAILABLE: 'users.dependency.unavailable',
  PHOTO_MISMATCH: 'users.photo.mismatch',
} as const;

export type UsersAuditEvent = ValueOf<typeof USERS_AUDIT_EVENTS>;

export const USERS_AUDIT_OUTCOMES = {
  ALLOWED: 'allowed',
  DENIED: 'denied',
  NOT_FOUND: 'not_found',
  RATE_LIMITED: 'rate_limited',
  UNAVAILABLE: 'unavailable',
} as const;

export type UsersAuditOutcome = ValueOf<typeof USERS_AUDIT_OUTCOMES>;

export interface UsersAuditFields {
  requestId?: string;
  actorUserId?: string;
  operation?: string;
  scope?: ReadScope;
  targetUserId?: string;
  outcome?: UsersAuditOutcome;
  durationMs?: number;
  route?: string;
  permission?: string;
  dependency?: string;
}

export interface UsersAuditPort {
  record(event: UsersAuditEvent, fields?: UsersAuditFields): void;
}
