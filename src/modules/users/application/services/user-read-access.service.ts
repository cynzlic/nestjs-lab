import { Inject, Injectable } from '@nestjs/common';
import { RbacDecisionService } from '@/modules/rbac/application/services/rbac-decision.service';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
  PermissionDeniedError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import {
  USER_READ_LIMITER_PORT,
  type UserReadLimiterPort,
} from '@/modules/users/application/ports/user-read-limiter.port';
import {
  USERS_AUDIT_EVENTS,
  USERS_AUDIT_OUTCOMES,
  USERS_AUDIT_PORT,
  type UsersAuditFields,
  type UsersAuditPort,
} from '@/modules/users/application/ports/users-audit.port';
import {
  InvalidUserIdError,
  UsersRateLimitedError,
} from '@/modules/users/domain/errors/users.errors';
import { isValidUserId } from '@/modules/users/domain/policies/user-id.policy';
import {
  READ_SCOPES,
  USERS_ACTIONS,
  USERS_PERMISSION,
  readScopeOf,
  type ReadScope,
  type UsersOperation,
} from '@/modules/users/domain/policies/user-read.policy';

export interface UserReadContext {
  readonly requestId: string;
  readonly actorUserId: string;
  readonly operation: UsersOperation;
  readonly route: string;
  readonly startedAt: number;
}

export interface AuthorizedRead {
  readonly scope: ReadScope;
  readonly targetUserId: string;
  readonly audit: UsersAuditFields;
}

const READ_ANY_CATEGORY = `${USERS_PERMISSION}@${USERS_ACTIONS.READ_ANY}`;

@Injectable()
export class UserReadAccessService {
  constructor(
    private readonly rbac: RbacDecisionService,
    @Inject(USER_READ_LIMITER_PORT)
    private readonly limiter: UserReadLimiterPort,
    @Inject(USERS_AUDIT_PORT)
    private readonly audit: UsersAuditPort,
  ) {}

  async authorize(
    context: UserReadContext,
    targetUserId: string,
  ): Promise<AuthorizedRead> {
    if (!isValidUserId(targetUserId)) {
      throw new InvalidUserIdError();
    }
    const scope = readScopeOf(targetUserId, context.actorUserId);
    const base: UsersAuditFields = {
      requestId: context.requestId,
      actorUserId: context.actorUserId,
      operation: context.operation,
      scope,
    };
    if (scope === READ_SCOPES.FOREIGN) {
      await this.assertReadAny(context, base);
    }
    const audit: UsersAuditFields = { ...base, targetUserId };
    const decision = this.limiter.consume(context.actorUserId, scope);
    if (!decision.allowed) {
      this.audit.record(USERS_AUDIT_EVENTS.RATE_LIMITED, {
        ...audit,
        outcome: USERS_AUDIT_OUTCOMES.RATE_LIMITED,
        durationMs: elapsedSince(context.startedAt),
      });
      throw new UsersRateLimitedError(decision.retryAfterSeconds);
    }
    return { scope, targetUserId, audit };
  }

  private async assertReadAny(
    context: UserReadContext,
    base: UsersAuditFields,
  ): Promise<void> {
    const allowed = await this.decideReadAny(context, base);
    if (allowed) {
      return;
    }
    this.audit.record(USERS_AUDIT_EVENTS.PERMISSION_DENIED, {
      ...base,
      route: context.route,
      permission: READ_ANY_CATEGORY,
      outcome: USERS_AUDIT_OUTCOMES.DENIED,
      durationMs: elapsedSince(context.startedAt),
    });
    throw new PermissionDeniedError();
  }

  private async decideReadAny(
    context: UserReadContext,
    base: UsersAuditFields,
  ): Promise<boolean> {
    try {
      const decision = await this.rbac.decide({
        userId: context.actorUserId,
        permission: USERS_PERMISSION,
        action: USERS_ACTIONS.READ_ANY,
      });
      return decision.allowed;
    } catch {
      this.audit.record(USERS_AUDIT_EVENTS.UNAVAILABLE, {
        ...base,
        route: context.route,
        dependency: AUTHORIZATION_DEPENDENCIES.RBAC_POLICY,
        outcome: USERS_AUDIT_OUTCOMES.UNAVAILABLE,
        durationMs: elapsedSince(context.startedAt),
      });
      throw new AuthorizationUnavailableError(
        AUTHORIZATION_DEPENDENCIES.RBAC_POLICY,
      );
    }
  }
}

export function elapsedSince(startedAt: number, now: number = Date.now()) {
  return Math.max(0, now - startedAt);
}
