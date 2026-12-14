import { Inject, Injectable } from '@nestjs/common';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';
import {
  AUTH_TOKEN_PORT,
  type AuthTokenPort,
} from '@auth/application/ports/auth-token.port';
import { isUserActive } from '@auth/domain/entities/user.entity';
import { InvalidSessionError } from '@auth/domain/errors/auth.errors';
import {
  SESSION_FAILURE_CATEGORIES,
  TOKEN_USES,
  type SessionFailureCategory,
} from '@auth/domain/policies/session.policy';
import { UserLookupService } from './user-lookup.service';

export interface AuthenticatedPrincipal {
  userId: string;
}

export interface AccessContext {
  ip?: string;
}

@Injectable()
export class SessionAccessService {
  constructor(
    private readonly users: UserLookupService,
    @Inject(AUTH_TOKEN_PORT)
    private readonly tokens: AuthTokenPort,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
  ) {}

  async authenticate(
    accessToken: string | undefined,
    context: AccessContext = {},
  ): Promise<AuthenticatedPrincipal> {
    const verification = this.tokens.verify(accessToken, TOKEN_USES.ACCESS);
    if (!verification.ok) {
      return this.deny(verification.category, context);
    }

    const user = await this.users.findById(verification.userId);
    if (!isUserActive(user)) {
      return this.deny(SESSION_FAILURE_CATEGORIES.USER_INACTIVE, {
        ...context,
        userId: verification.userId,
      });
    }
    return { userId: user.id };
  }

  private deny(
    category: SessionFailureCategory,
    context: AccessContext & { userId?: string },
  ): never {
    this.audit.record(AUTH_AUDIT_EVENTS.ACCESS_DENIED, {
      category,
      userId: context.userId,
      ip: context.ip,
    });
    throw new InvalidSessionError();
  }
}
