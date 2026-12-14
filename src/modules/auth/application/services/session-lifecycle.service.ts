import { Inject, Injectable } from '@nestjs/common';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';
import {
  AUTH_TOKEN_PORT,
  type AuthTokenPort,
  type IssuedTokenPair,
} from '@auth/application/ports/auth-token.port';
import { ServiceUnavailableError } from '@auth/domain/errors/auth.errors';
import {
  SessionAccessService,
  type AccessContext,
} from './session-access.service';

@Injectable()
export class SessionLifecycleService {
  constructor(
    private readonly sessionAccess: SessionAccessService,
    @Inject(AUTH_TOKEN_PORT)
    private readonly tokens: AuthTokenPort,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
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
