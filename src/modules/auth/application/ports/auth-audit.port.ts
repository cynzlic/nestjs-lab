import type { ValueOf } from '@/common/types';
import type { VerificationMethod } from '@auth/domain/entities/verification-attempt.entity';
import type { SessionFailureCategory } from '@auth/domain/policies/session.policy';
import type { UnavailableDependency } from '@auth/domain/errors/auth.errors';

export const AUTH_AUDIT_PORT = Symbol('AUTH_AUDIT_PORT');

export const AUTH_AUDIT_EVENTS = {
  ACCESS_DENIED: 'auth.access.denied',
  CSRF_REJECTED: 'auth.csrf.rejected',
  DEPENDENCY_UNAVAILABLE: 'auth.dependency.unavailable',
} as const;

export type AuthAuditEvent = ValueOf<typeof AUTH_AUDIT_EVENTS>;

export interface AuthAuditFields {
  userId?: string;
  email?: string;
  attemptId?: string;
  method?: VerificationMethod;
  reason?: string;
  category?: SessionFailureCategory;
  dependency?: UnavailableDependency;
  ip?: string;
  retryAfterSeconds?: number;
}

export interface AuthAuditPort {
  record(event: AuthAuditEvent, fields?: AuthAuditFields): void;
}
