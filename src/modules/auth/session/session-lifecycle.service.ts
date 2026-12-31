import { Injectable } from '@nestjs/common';
import { ServiceUnavailableError } from '@auth/shared/auth.errors';
import {
  SessionAccessService,
  type AccessContext,
} from './session-access.service';
import {
  AUTH_AUDIT_EVENTS,
  AuthAuditLogger,
} from '@auth/shared/auth-audit.logger';
import {
  JwtTokenService,
  type IssuedTokenPair,
} from '@auth/session/jwt-token.service';

@Injectable()
export class SessionLifecycleService {
  constructor(
    private readonly sessionAccess: SessionAccessService,
    private readonly tokens: JwtTokenService,
    private readonly audit: AuthAuditLogger,
  ) {}

  async refresh(
    refreshToken: string | undefined,
    context: AccessContext = {},
  ): Promise<IssuedTokenPair> {
    const { userId } = await this.sessionAccess.authenticateRefresh(
      refreshToken,
      context,
    );
    let pair: IssuedTokenPair;
    try {
      pair = this.tokens.issuePair(userId);
    } catch (error) {
      if (error instanceof ServiceUnavailableError) {
        this.audit.record(AUTH_AUDIT_EVENTS.DEPENDENCY_UNAVAILABLE, {
          dependency: error.dependency,
          userId,
          ip: context.ip,
        });
      }
      throw error;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.REFRESH_SUCCEEDED, {
      userId,
      ip: context.ip,
    });
    return pair;
  }

  logout(context: AccessContext = {}): void {
    this.audit.record(AUTH_AUDIT_EVENTS.LOGOUT, { ip: context.ip });
  }
}
