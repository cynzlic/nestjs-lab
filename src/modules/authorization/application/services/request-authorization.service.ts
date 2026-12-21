import { Inject, Injectable } from '@nestjs/common';
import { SessionAccessService } from '@auth/application/services/session-access.service';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@auth/domain/errors/auth.errors';
import { RbacDecisionService } from '@/modules/rbac/application/services/rbac-decision.service';
import type { PermissionAction } from '@/modules/rbac/domain/policies/permission.policy';
import {
  AUTHORIZATION_AUDIT_EVENTS,
  AUTHORIZATION_AUDIT_PORT,
  AUTHORIZATION_DECISIONS,
  type AuthorizationAuditPort,
} from '@/modules/authorization/application/ports/authorization-audit.port';
import {
  RECEIPT_VERIFIERS,
  type ReceiptVerification,
  type ReceiptVerifierRegistry,
} from '@/modules/authorization/application/ports/receipt-verifier.port';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
  PermissionDeniedError,
  type AuthorizationDependency,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type {
  ProtectedOperation,
  ReceiptOperation,
} from '@/modules/authorization/domain/policies/operation-declaration.policy';

export interface AuthorizationInput {
  readonly requestId: string;
  readonly operation: ProtectedOperation | ReceiptOperation;
  readonly accessToken: string | undefined;
  readonly receipt: string | undefined;
  readonly csrfPassed: boolean;
  readonly ip?: string;
  readonly route?: string;
}

interface GrantBase {
  readonly requestId: string;
  readonly operation: string;
  readonly critical: boolean;
}

export interface SessionGrant extends GrantBase {
  readonly mode: 'session';
  readonly userId: string;
  readonly required: PermissionAction;
  readonly policyVersion: string;
}

export interface ReceiptGrant extends GrantBase {
  readonly mode: 'receipt';
  readonly subjectId: string;
}

export type AuthorizationGrant = SessionGrant | ReceiptGrant;

@Injectable()
export class RequestAuthorizationService {
  constructor(
    private readonly sessions: SessionAccessService,
    private readonly rbac: RbacDecisionService,
    @Inject(RECEIPT_VERIFIERS)
    private readonly verifiers: ReceiptVerifierRegistry,
    @Inject(AUTHORIZATION_AUDIT_PORT)
    private readonly audit: AuthorizationAuditPort,
  ) {}

  async authorize(input: AuthorizationInput): Promise<AuthorizationGrant> {
    const { operation } = input;
    if (operation.kind === 'receipt' && input.receipt !== undefined) {
      return this.authorizeReceipt(input, operation);
    }
    const required =
      operation.kind === 'receipt' ? operation.fallback : operation.required;
    if (required === null) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.RECEIPT_REJECTED, {
        requestId: input.requestId,
        operation: operation.name,
        decision: AUTHORIZATION_DECISIONS.DENY,
      });
      throw new PermissionDeniedError();
    }
    return this.authorizeSession(input, required);
  }

  private async authorizeSession(
    input: AuthorizationInput,
    required: PermissionAction,
  ): Promise<SessionGrant> {
    const base = {
      requestId: input.requestId,
      operation: input.operation.name,
    };
    const userId = await this.authenticate(input);
    this.assertCsrf(input, userId);

    const decision = await this.decide(input, userId, required);
    const fields = {
      ...base,
      route: input.route,
      actorUserId: userId,
      permission: required.permission,
      action: required.action,
      policyVersion: decision.policyVersion,
    };
    if (!decision.allowed) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.PERMISSION_DENIED, {
        ...fields,
        decision: AUTHORIZATION_DECISIONS.DENY,
      });
      throw new PermissionDeniedError();
    }
    if (input.operation.critical) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.PERMISSION_ALLOWED, {
        ...fields,
        decision: AUTHORIZATION_DECISIONS.ALLOW,
      });
    }
    return {
      ...base,
      mode: 'session',
      critical: input.operation.critical,
      userId,
      required,
      policyVersion: decision.policyVersion,
    };
  }

  private async authorizeReceipt(
    input: AuthorizationInput,
    operation: ReceiptOperation,
  ): Promise<ReceiptGrant> {
    const base = { requestId: input.requestId, operation: operation.name };
    this.assertCsrf(input);
    const verification = await this.verifyReceipt(input, operation);
    if (!verification.ok) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.RECEIPT_REJECTED, {
        ...base,
        decision: AUTHORIZATION_DECISIONS.DENY,
      });
      throw new PermissionDeniedError();
    }
    this.audit.record(AUTHORIZATION_AUDIT_EVENTS.RECEIPT_ACCEPTED, {
      ...base,
      actorUserId: verification.subjectId,
      decision: AUTHORIZATION_DECISIONS.ALLOW,
    });
    return {
      ...base,
      mode: 'receipt',
      critical: operation.critical,
      subjectId: verification.subjectId,
    };
  }

  private async verifyReceipt(
    input: AuthorizationInput,
    operation: ReceiptOperation,
  ): Promise<ReceiptVerification> {
    const receipt = input.receipt ?? '';
    if (receipt.length === 0) {
      return { ok: false };
    }
    const verifier = this.verifiers.get(operation.receipt.verifier);
    if (verifier === undefined) {
      return this.unavailable(input, AUTHORIZATION_DEPENDENCIES.ROUTE_CONFIG);
    }
    try {
      return await verifier.verify(receipt, {
        requestId: input.requestId,
        operation: operation.name,
      });
    } catch {
      return this.unavailable(
        input,
        AUTHORIZATION_DEPENDENCIES.RECEIPT_VERIFIER,
      );
    }
  }

  private async authenticate(input: AuthorizationInput): Promise<string> {
    try {
      const principal = await this.sessions.authenticate(input.accessToken, {
        ip: input.ip,
      });
      return principal.userId;
    } catch (error) {
      if (!(error instanceof InvalidSessionError)) {
        return this.unavailable(input, AUTHORIZATION_DEPENDENCIES.USERS_DB);
      }
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.SESSION_REJECTED, {
        requestId: input.requestId,
        operation: input.operation.name,
        route: input.route,
        decision: AUTHORIZATION_DECISIONS.DENY,
      });
      throw error;
    }
  }

  private assertCsrf(input: AuthorizationInput, actorUserId?: string): void {
    if (input.csrfPassed) {
      return;
    }
    this.audit.record(AUTHORIZATION_AUDIT_EVENTS.CSRF_REJECTED, {
      requestId: input.requestId,
      operation: input.operation.name,
      route: input.route,
      actorUserId,
      decision: AUTHORIZATION_DECISIONS.DENY,
    });
    throw new CsrfRejectedError();
  }

  private async decide(
    input: AuthorizationInput,
    userId: string,
    required: PermissionAction,
  ) {
    try {
      return await this.rbac.decide({ userId, ...required });
    } catch {
      return this.unavailable(input, AUTHORIZATION_DEPENDENCIES.RBAC_POLICY, {
        actorUserId: userId,
      });
    }
  }

  private unavailable(
    input: AuthorizationInput,
    dependency: AuthorizationDependency,
    extra: { actorUserId?: string } = {},
  ): never {
    this.audit.record(AUTHORIZATION_AUDIT_EVENTS.UNAVAILABLE, {
      requestId: input.requestId,
      operation: input.operation.name,
      route: input.route,
      dependency,
      ...extra,
    });
    throw new AuthorizationUnavailableError(dependency);
  }
}
