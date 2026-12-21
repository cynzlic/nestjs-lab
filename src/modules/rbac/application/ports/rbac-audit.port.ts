import type { ValueOf } from '@/common/types';

export const RBAC_AUDIT_PORT = Symbol('RBAC_AUDIT_PORT');

export const RBAC_AUDIT_EVENTS = {
  ADMIN_MUTATION: 'rbac.admin.mutation',
  ADMIN_REJECTED: 'rbac.admin.rejected',
  VERSION_BUMPED: 'rbac.policy.version_bumped',
  SNAPSHOT_RELOADED: 'rbac.snapshot.reloaded',
  SNAPSHOT_FAILED: 'rbac.snapshot.reload_failed',
  BOOTSTRAP_COMPLETED: 'rbac.bootstrap.completed',
  BOOTSTRAP_SKIPPED: 'rbac.bootstrap.skipped',
  BOOTSTRAP_ADMIN_MISSING: 'rbac.bootstrap.admin_missing',
} as const;

export type RbacAuditEvent = ValueOf<typeof RBAC_AUDIT_EVENTS>;

export interface RbacAuditFields {
  requestId?: string;
  actorUserId?: string;
  operation?: string;
  method?: string;
  route?: string;
  targetType?: string;
  targetId?: string;
  status?: number;
  code?: string;
  reason?: string;
  policyVersion?: string;
  previousVersion?: string;
  assignedUsers?: number;
}

export interface RbacAuditPort {
  record(event: RbacAuditEvent, fields?: RbacAuditFields): void;
}
