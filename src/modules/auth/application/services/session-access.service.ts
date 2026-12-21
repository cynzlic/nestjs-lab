import { Inject, Injectable } from '@nestjs/common';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditEvent,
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
  type TokenUse,
} from '@auth/domain/policies/session.policy';
import { UserLookupService } from './user-lookup.service';

export interface AuthenticatedPrincipal {
  userId: string;
}

export interface AccessContext {
  ip?: string;
}

const DENIAL_EVENTS: Readonly<Record<TokenUse, AuthAuditEvent>> = {
  [TOKEN_USES.ACCESS]: AUTH_AUDIT_EVENTS.ACCESS_DENIED,
  [TOKEN_USES.REFRESH]: AUTH_AUDIT_EVENTS.REFRESH_FAILED,
};

@Injectable()
export class SessionAccessService {
  constructor(
    private readonly users: UserLookupService,
    @Inject(AUTH_TOKEN_PORT)
    private readonly tokens: AuthTokenPort,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
  ) {}

  authenticate(
    accessToken: string | undefined,
    context: AccessContext = {},
  ): Promise<AuthenticatedPrincipal> {
    return this.verifyActiveSession(accessToken, TOKEN_USES.ACCESS, context);
  }

  authenticateRefresh(
    refreshToken: string | undefined,
    context: AccessContext = {},
  ): Promise<AuthenticatedPrincipal> {
    return this.verifyActiveSession(refreshToken, TOKEN_USES.REFRESH, context);
  }

  private async verifyActiveSession(
    token: string | undefined,
    use: TokenUse,
    context: AccessContext,
  ): Promise<AuthenticatedPrincipal> {
    const verification = this.tokens.verify(token, use);
    if (!verification.ok) {
      return this.deny(use, verification.category, context);
    }

    const user = await this.users.findStatusById(verification.userId);
    if (!isUserActive(user)) {
      return this.deny(use, SESSION_FAILURE_CATEGORIES.USER_INACTIVE, {
        ...context,
        userId: verification.userId,
      });
    }
    return { userId: user.id };
  }

  private deny(
    use: TokenUse,
    category: SessionFailureCategory,
    context: AccessContext & { userId?: string },
  ): never {
    this.audit.record(DENIAL_EVENTS[use], {
      category,
      userId: context.userId,
      ip: context.ip,
    });
    throw new InvalidSessionError();
  }
}
