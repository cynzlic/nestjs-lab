import type { RbacPrincipal } from '@/modules/rbac';
import { Injectable } from '@nestjs/common';
import { isUserActive } from '@/modules/users';
import { InvalidSessionError } from '@auth/shared/auth.errors';
import {
  SESSION_FAILURE_CATEGORIES,
  TOKEN_USES,
  type SessionFailureCategory,
  type TokenUse,
} from './session.constants';
import { UserLookupService } from '@auth/shared/user-lookup.service';
import {
  AUTH_AUDIT_EVENTS,
  type AuthAuditEvent,
  AuthAuditLogger,
} from '@auth/shared/auth-audit.logger';
import { JwtTokenService } from '@auth/session/jwt-token.service';

export type AuthenticatedPrincipal = RbacPrincipal;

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
    private readonly tokens: JwtTokenService,
    private readonly audit: AuthAuditLogger,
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

    const user = await this.users.findAccountById(verification.userId);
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
