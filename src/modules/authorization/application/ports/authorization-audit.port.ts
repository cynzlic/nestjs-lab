import type { ValueOf } from '@/common/types';
import type { AuthorizationDependency } from '@/modules/authorization/domain/errors/authorization.errors';
import type { DeclarationDefect } from '@/modules/authorization/domain/policies/operation-declaration.policy';

export const AUTHORIZATION_AUDIT_PORT = Symbol('AUTHORIZATION_AUDIT_PORT');

export const AUTHORIZATION_AUDIT_EVENTS = {
  SESSION_REJECTED: 'authz.session.rejected',
  CSRF_REJECTED: 'authz.csrf.rejected',
  PERMISSION_DENIED: 'authz.permission.denied',
  PERMISSION_ALLOWED: 'authz.permission.allowed',
  RECEIPT_ACCEPTED: 'authz.receipt.accepted',
  RECEIPT_REJECTED: 'authz.receipt.rejected',
  OWNERSHIP_DENIED: 'authz.ownership.denied',
  RESOURCE_ALLOWED: 'authz.resource.allowed',
  UNAVAILABLE: 'authz.unavailable',
  DECLARATION_DEFECT: 'authz.declaration.defect',
} as const;

export type AuthorizationAuditEvent = ValueOf<
  typeof AUTHORIZATION_AUDIT_EVENTS
>;

export const AUTHORIZATION_DECISIONS = {
  ALLOW: 'allow',
  DENY: 'deny',
} as const;

export type AuthorizationDecision = ValueOf<typeof AUTHORIZATION_DECISIONS>;

export interface AuthorizationAuditFields {
  requestId?: string;
  actorUserId?: string;
  operation?: string;
  permission?: string;
  action?: string;
  policyVersion?: string;
  decision?: AuthorizationDecision;
  resourceId?: string;
  dependency?: AuthorizationDependency;
  defect?: DeclarationDefect;
  route?: string;
}

export interface AuthorizationAuditPort {
  record(
    event: AuthorizationAuditEvent,
    fields?: AuthorizationAuditFields,
  ): void;
}
