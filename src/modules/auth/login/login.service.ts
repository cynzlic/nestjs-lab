import { Injectable } from '@nestjs/common';
import { randomBytes } from 'crypto';
import {
  isUserActive,
  normalizeEmail,
  type UserCredentials,
} from '@/modules/users';
import {
  InvalidCredentialsError,
  RateLimitedError,
  ServiceUnavailableError,
} from '@auth/shared/auth.errors';
import { LoginChallengePolicy } from './login-challenge.policy';
import { LoginChallengeService } from './login-challenge.service';
import type { LoginInput, LoginResult } from './login.results';
import { UserLookupService } from '@auth/shared/user-lookup.service';
import {
  AUTH_AUDIT_EVENTS,
  AuthAuditLogger,
} from '@auth/shared/auth-audit.logger';
import {
  JwtTokenService,
  type IssuedTokenPair,
} from '@auth/session/jwt-token.service';
import { PasswordHasher } from '@auth/shared/password-hasher';
import { LoginFailureLimiter } from './login-failure.limiter';

const UNKNOWN_IP = 'unknown';

@Injectable()
export class LoginService {
  private dummyHash?: Promise<string>;

  constructor(
    private readonly users: UserLookupService,
    private readonly policy: LoginChallengePolicy,
    private readonly challenges: LoginChallengeService,
    private readonly passwordHasher: PasswordHasher,
    private readonly tokens: JwtTokenService,
    private readonly audit: AuthAuditLogger,
    private readonly failureLimiter: LoginFailureLimiter,
  ) {}

  async login(input: LoginInput): Promise<LoginResult> {
    const email = normalizeEmail(input.email);
    const limiterIp = input.ip ?? UNKNOWN_IP;
    this.assertNotRateLimited(email, limiterIp, input.ip);

    const user = await this.users.findCredentialsByEmail(email);
    const passwordMatches = await this.verifyPassword(user, input.password);

    if (!user || !passwordMatches || !isUserActive(user)) {
      this.failureLimiter.recordFailure(email, limiterIp);
      this.recordFailure(email, user, passwordMatches, input.ip);
      throw new InvalidCredentialsError();
    }

    const settings = this.policy.currentSettings();
    if (!settings.enabled) {
      const tokens = this.issueTokens(user.id, input.ip);
      this.audit.record(AUTH_AUDIT_EVENTS.LOGIN_SUCCEEDED, {
        userId: user.id,
        ip: input.ip,
      });
      return { kind: 'session', tokens };
    }

    const challenge = await this.challenges.issue(user.id, settings.method, {
      ip: input.ip,
    });
    return { kind: 'challenge', challenge };
  }

  private assertNotRateLimited(
    email: string,
    limiterIp: string,
    ip?: string,
  ): void {
    const retryAfterSeconds = this.failureLimiter.retryAfterSeconds(
      email,
      limiterIp,
    );
    if (retryAfterSeconds === 0) {
      return;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.RATE_LIMITED, {
      reason: 'login_failed_checks',
      email,
      ip,
      retryAfterSeconds,
    });
    throw new RateLimitedError(retryAfterSeconds);
  }

  private async verifyPassword(
    user: UserCredentials | null,
    password: string,
  ): Promise<boolean> {
    const hash = user?.passwordHash ?? (await this.getDummyHash());
    try {
      const matches = await this.passwordHasher.verify(hash, password);
      return user !== null && matches;
    } catch {
      return false;
    }
  }

  private getDummyHash(): Promise<string> {
    this.dummyHash ??= this.passwordHasher.hash(
      randomBytes(32).toString('base64url'),
    );
    return this.dummyHash;
  }

  private issueTokens(userId: string, ip?: string): IssuedTokenPair {
    try {
      return this.tokens.issuePair(userId);
    } catch (error) {
      if (error instanceof ServiceUnavailableError) {
        this.audit.record(AUTH_AUDIT_EVENTS.DEPENDENCY_UNAVAILABLE, {
          dependency: error.dependency,
          userId,
          ip,
        });
      }
      throw error;
    }
  }

  private recordFailure(
    email: string,
    user: UserCredentials | null,
    passwordMatches: boolean,
    ip?: string,
  ): void {
    if (!user) {
      this.audit.record(AUTH_AUDIT_EVENTS.LOGIN_FAILED, {
        email,
        reason: 'unknown_email',
        ip,
      });
      return;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.LOGIN_FAILED, {
      userId: user.id,
      reason: passwordMatches ? `status_${user.status}` : 'wrong_password',
      ip,
    });
  }
}
