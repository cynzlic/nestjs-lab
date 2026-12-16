import { Inject, Injectable } from '@nestjs/common';
import { randomBytes } from 'crypto';
import { LoginCommand } from '@auth/application/commands/login.command';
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
import {
  PASSWORD_HASHER_PORT,
  type PasswordHasherPort,
} from '@auth/application/ports/password-hasher.port';
import { UserEntity, isUserActive } from '@auth/domain/entities/user.entity';
import {
  LOGIN_FAILURE_LIMITER_PORT,
  type LoginFailureLimiterPort,
} from '@auth/application/ports/login-failure-limiter.port';
import {
  InvalidCredentialsError,
  RateLimitedError,
  ServiceUnavailableError,
} from '@auth/domain/errors/auth.errors';
import { normalizeEmail } from '@auth/domain/policies/email.policy';
import { LoginChallengePolicy } from '@auth/domain/policies/login-challenge.policy';
import { LoginChallengeService } from './login-challenge.service';
import type { LoginResult } from './login.results';
import { UserLookupService } from './user-lookup.service';

const UNKNOWN_IP = 'unknown';

@Injectable()
export class LoginService {
  private dummyHash?: Promise<string>;

  constructor(
    private readonly users: UserLookupService,
    private readonly policy: LoginChallengePolicy,
    private readonly challenges: LoginChallengeService,
    @Inject(PASSWORD_HASHER_PORT)
    private readonly passwordHasher: PasswordHasherPort,
    @Inject(AUTH_TOKEN_PORT)
    private readonly tokens: AuthTokenPort,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
    @Inject(LOGIN_FAILURE_LIMITER_PORT)
    private readonly failureLimiter: LoginFailureLimiterPort,
  ) {}

  async execute(command: LoginCommand): Promise<LoginResult> {
    const email = normalizeEmail(command.email);
    const limiterIp = command.ip ?? UNKNOWN_IP;
    this.assertNotRateLimited(email, limiterIp, command.ip);

    const user = await this.users.findByEmail(email);
    const passwordMatches = await this.verifyPassword(user, command.password);

    if (!user || !passwordMatches || !isUserActive(user)) {
      this.failureLimiter.recordFailure(email, limiterIp);
      this.recordFailure(email, user, passwordMatches, command.ip);
      throw new InvalidCredentialsError();
    }

    const settings = this.policy.currentSettings();
    if (!settings.enabled) {
      const tokens = this.issueTokens(user.id, command.ip);
      this.audit.record(AUTH_AUDIT_EVENTS.LOGIN_SUCCEEDED, {
        userId: user.id,
        ip: command.ip,
      });
      return { kind: 'session', tokens };
    }

    const challenge = await this.challenges.issue(user.id, settings.method, {
      ip: command.ip,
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
    user: UserEntity | null,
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
    user: UserEntity | null,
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
