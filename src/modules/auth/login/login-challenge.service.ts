import { Injectable } from '@nestjs/common';
import { randomUUID } from 'crypto';
import { DataSource, EntityManager, IsNull } from 'typeorm';
import { LoginConfirmation } from './login-confirmation';
import {
  LOGIN_CHALLENGE_CONSUMED_REASONS,
  LoginChallengeEntity,
  type LoginChallengeConsumedReason,
} from './login-challenge.entity';
import { UsersService, isUserActive, type UserAccount } from '@/modules/users';
import {
  AuthDomainError,
  InvalidCredentialsError,
  LoginChallengeAttemptsExhaustedError,
  LoginChallengeCooldownError,
  LoginChallengeDeliveryFailedError,
  LoginChallengeInvalidError,
  LoginChallengeLockedError,
  UNAVAILABLE_DEPENDENCIES,
} from '@auth/shared/auth.errors';
import { LoginChallengePolicy } from './login-challenge.policy';
import {
  toLoginChallengeResult,
  type LoginChallengeResult,
  type ResendLoginChallengeInput,
} from './login.results';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/shared/verification-method';
import {
  AUTH_AUDIT_EVENTS,
  type AuthAuditEvent,
  AuthAuditLogger,
} from '@auth/shared/auth-audit.logger';
import {
  JwtTokenService,
  type IssuedTokenPair,
} from '@auth/session/jwt-token.service';
import { LoginChallengeSecretService } from './login-challenge-secret.service';
import { AuthMailer } from '@auth/mail/auth-mailer';
import { runInTransaction } from '@auth/shared/database-transaction';

const LOCK = { mode: 'pessimistic_write' } as const;

interface IssuedChallenge {
  challenge: LoginChallengeEntity;
  secret: string;
  email: string;
}

interface AuditedFailure {
  error: AuthDomainError;
  event: AuthAuditEvent;
  reason: string;
}

type ConfirmOutcome =
  | {
      ok: true;
      userId: string;
      method: VerificationMethod;
      tokens: IssuedTokenPair;
    }
  | ({ ok: false; userId?: string } & AuditedFailure);

type ResendOutcome =
  | ({ ok: true } & IssuedChallenge)
  | ({ ok: false; userId?: string } & AuditedFailure);

type Usability =
  | { usable: true; user: UserAccount }
  | { usable: false; failure: AuditedFailure; consumeAsInactive: boolean };

function invalid(reason: string): AuditedFailure {
  return {
    error: new LoginChallengeInvalidError(reason),
    event: AUTH_AUDIT_EVENTS.CHALLENGE_INVALID,
    reason,
  };
}

export interface ChallengeContext {
  ip?: string;
}

@Injectable()
export class LoginChallengeService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly users: UsersService,
    private readonly policy: LoginChallengePolicy,
    private readonly secrets: LoginChallengeSecretService,
    private readonly mail: AuthMailer,
    private readonly tokens: JwtTokenService,
    private readonly audit: AuthAuditLogger,
  ) {}

  async issue(
    userId: string,
    method: VerificationMethod,
    context: ChallengeContext = {},
  ): Promise<LoginChallengeResult> {
    const now = new Date();
    const issued = await this.inTransaction(async (manager) => {
      const user = await this.users.lockAccountById(manager, userId);
      if (!isUserActive(user)) {
        throw new InvalidCredentialsError();
      }
      const prior = await manager.findOne(LoginChallengeEntity, {
        where: { userId, consumedAt: IsNull() },
        lock: LOCK,
      });
      if (prior) {
        this.assertCooldownElapsed(prior, now, context);
        this.consume(prior, LOGIN_CHALLENGE_CONSUMED_REASONS.REPLACED, now);
        await manager.save(LoginChallengeEntity, prior);
      }
      return this.createChallenge(manager, user, method, now);
    });

    this.audit.record(AUTH_AUDIT_EVENTS.CHALLENGE_CREATED, {
      userId,
      attemptId: issued.challenge.id,
      method,
      ip: context.ip,
    });
    await this.deliver(issued, context);
    return toLoginChallengeResult(issued.challenge, this.policy);
  }

  async confirm(confirmation: LoginConfirmation): Promise<IssuedTokenPair> {
    const now = new Date();
    const outcome = await this.inTransaction((manager) =>
      this.confirmLocked(manager, confirmation, now),
    );

    if (!outcome.ok) {
      this.audit.record(outcome.event, {
        attemptId: confirmation.attemptId,
        userId: outcome.userId,
        method: confirmation.method,
        reason: outcome.reason,
        ip: confirmation.ip,
      });
      throw outcome.error;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.CHALLENGE_CONFIRMED, {
      attemptId: confirmation.attemptId,
      userId: outcome.userId,
      method: outcome.method,
      ip: confirmation.ip,
    });
    this.audit.record(AUTH_AUDIT_EVENTS.LOGIN_SUCCEEDED, {
      userId: outcome.userId,
      method: outcome.method,
      ip: confirmation.ip,
    });
    return outcome.tokens;
  }

  async resend(
    input: ResendLoginChallengeInput,
  ): Promise<LoginChallengeResult> {
    const now = new Date();
    const context = { ip: input.ip };
    const outcome = await this.inTransaction((manager) =>
      this.rotateLocked(manager, input.attemptId, now, context),
    );

    if (!outcome.ok) {
      this.audit.record(outcome.event, {
        attemptId: input.attemptId,
        userId: outcome.userId,
        reason: outcome.reason,
        ip: input.ip,
      });
      throw outcome.error;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.CHALLENGE_RESENT, {
      userId: outcome.challenge.userId,
      attemptId: outcome.challenge.id,
      method: outcome.challenge.method,
      ip: input.ip,
    });
    await this.deliver(outcome, context);
    return toLoginChallengeResult(outcome.challenge, this.policy);
  }

  private async confirmLocked(
    manager: EntityManager,
    confirmation: LoginConfirmation,
    now: Date,
  ): Promise<ConfirmOutcome> {
    const located = await this.lockChallengeWithUser(
      manager,
      confirmation.attemptId,
    );
    if (!located) {
      return { ok: false, ...invalid('not_found') };
    }
    const { challenge } = located;
    const usability = this.checkUsable(challenge, located.user);
    if (!usability.usable) {
      if (usability.consumeAsInactive) {
        await this.consumeAsInactive(manager, challenge, now);
      }
      return { ok: false, userId: challenge.userId, ...usability.failure };
    }

    if (challenge.method !== confirmation.method) {
      return {
        ok: false,
        userId: challenge.userId,
        ...invalid('method_mismatch'),
      };
    }
    if (this.policy.isExpired(challenge, now)) {
      return {
        ok: false,
        userId: challenge.userId,
        error: new LoginChallengeInvalidError('expired'),
        event: AUTH_AUDIT_EVENTS.CHALLENGE_EXPIRED,
        reason: 'expired',
      };
    }

    if (
      !this.secrets.matches(
        challenge.secretHash,
        challenge.id,
        confirmation.secret,
      )
    ) {
      return this.recordWrongSecret(manager, challenge, now);
    }

    this.consume(challenge, LOGIN_CHALLENGE_CONSUMED_REASONS.CONFIRMED, now);
    await manager.save(LoginChallengeEntity, challenge);
    const tokens = this.tokens.issuePair(challenge.userId, now);
    return {
      ok: true,
      userId: challenge.userId,
      method: challenge.method,
      tokens,
    };
  }

  private async rotateLocked(
    manager: EntityManager,
    attemptId: string,
    now: Date,
    context: ChallengeContext,
  ): Promise<ResendOutcome> {
    const located = await this.lockChallengeWithUser(manager, attemptId);
    if (!located) {
      return { ok: false, ...invalid('not_found') };
    }
    const { challenge } = located;
    const usability = this.checkUsable(challenge, located.user);
    if (!usability.usable) {
      if (usability.consumeAsInactive) {
        await this.consumeAsInactive(manager, challenge, now);
        return {
          ok: false,
          userId: challenge.userId,
          ...invalid('user_inactive'),
        };
      }
      return { ok: false, userId: challenge.userId, ...usability.failure };
    }
    this.assertCooldownElapsed(challenge, now, context);

    const secret = this.secrets.generate(challenge.method);
    challenge.secretHash = this.secrets.hash(challenge.id, secret);
    challenge.attempts = 0;
    challenge.lastSentAt = now;
    await manager.save(LoginChallengeEntity, challenge);
    return { ok: true, challenge, secret, email: usability.user.email };
  }

  private async lockChallengeWithUser(
    manager: EntityManager,
    attemptId: string,
  ): Promise<{
    user: UserAccount | null;
    challenge: LoginChallengeEntity;
  } | null> {
    const reference = await manager.findOne(LoginChallengeEntity, {
      where: { id: attemptId },
      select: { id: true, userId: true },
    });
    if (!reference) {
      return null;
    }
    const user = await this.users.lockAccountById(manager, reference.userId);
    const challenge = await manager.findOne(LoginChallengeEntity, {
      where: { id: attemptId },
      lock: LOCK,
    });
    return challenge ? { user, challenge } : null;
  }

  private checkUsable(
    challenge: LoginChallengeEntity,
    user: UserAccount | null,
  ): Usability {
    if (challenge.consumedAt !== null) {
      return {
        usable: false,
        failure:
          challenge.consumedReason ===
          LOGIN_CHALLENGE_CONSUMED_REASONS.ATTEMPTS_EXHAUSTED
            ? {
                error: new LoginChallengeLockedError(),
                event: AUTH_AUDIT_EVENTS.CHALLENGE_EXHAUSTED,
                reason: 'already_exhausted',
              }
            : invalid(challenge.consumedReason ?? 'consumed'),
        consumeAsInactive: false,
      };
    }
    if (!isUserActive(user)) {
      return {
        usable: false,
        failure: {
          error: new InvalidCredentialsError(),
          event: AUTH_AUDIT_EVENTS.CHALLENGE_INVALID,
          reason: 'user_inactive',
        },
        consumeAsInactive: true,
      };
    }
    return { usable: true, user };
  }

  private async recordWrongSecret(
    manager: EntityManager,
    challenge: LoginChallengeEntity,
    now: Date,
  ): Promise<ConfirmOutcome> {
    if (challenge.method !== VERIFICATION_METHODS.OTP) {
      return {
        ok: false,
        userId: challenge.userId,
        ...invalid('wrong_secret'),
      };
    }
    challenge.attempts += 1;
    if (!this.policy.isExhaustedAfterFailure(challenge)) {
      await manager.save(LoginChallengeEntity, challenge);
      return {
        ok: false,
        userId: challenge.userId,
        ...invalid('wrong_secret'),
      };
    }
    this.consume(
      challenge,
      LOGIN_CHALLENGE_CONSUMED_REASONS.ATTEMPTS_EXHAUSTED,
      now,
    );
    await manager.save(LoginChallengeEntity, challenge);
    return {
      ok: false,
      userId: challenge.userId,
      error: new LoginChallengeAttemptsExhaustedError(),
      event: AUTH_AUDIT_EVENTS.CHALLENGE_EXHAUSTED,
      reason: 'attempts_exhausted',
    };
  }

  private async createChallenge(
    manager: EntityManager,
    user: UserAccount,
    method: VerificationMethod,
    now: Date,
  ): Promise<IssuedChallenge> {
    const id = randomUUID();
    const secret = this.secrets.generate(method);
    const challenge = manager.create(LoginChallengeEntity, {
      id,
      userId: user.id,
      method,
      secretHash: this.secrets.hash(id, secret),
      attempts: 0,
      lastSentAt: now,
      consumedAt: null,
      consumedReason: null,
    });
    await manager.insert(LoginChallengeEntity, challenge);
    return { challenge, secret, email: user.email };
  }

  private assertCooldownElapsed(
    challenge: LoginChallengeEntity,
    now: Date,
    context: ChallengeContext,
  ): void {
    const waitSeconds = this.policy.secondsUntilResend(challenge, now);
    if (waitSeconds === 0) {
      return;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.CHALLENGE_COOLDOWN, {
      userId: challenge.userId,
      attemptId: challenge.id,
      retryAfterSeconds: waitSeconds,
      ip: context.ip,
    });
    throw new LoginChallengeCooldownError(waitSeconds);
  }

  private async consumeAsInactive(
    manager: EntityManager,
    challenge: LoginChallengeEntity,
    now: Date,
  ): Promise<void> {
    this.consume(
      challenge,
      LOGIN_CHALLENGE_CONSUMED_REASONS.USER_INACTIVE,
      now,
    );
    await manager.save(LoginChallengeEntity, challenge);
  }

  private consume(
    challenge: LoginChallengeEntity,
    reason: LoginChallengeConsumedReason,
    now: Date,
  ): void {
    challenge.consumedAt = now;
    challenge.consumedReason = reason;
  }

  private async deliver(
    issued: IssuedChallenge,
    context: ChallengeContext,
  ): Promise<void> {
    const { challenge, secret, email } = issued;
    try {
      if (challenge.method === VERIFICATION_METHODS.OTP) {
        await this.mail.sendLoginCode({ to: email, code: secret });
      } else {
        await this.mail.sendLoginLink({
          to: email,
          token: `${challenge.id}.${secret}`,
        });
      }
    } catch {
      this.audit.record(AUTH_AUDIT_EVENTS.DEPENDENCY_UNAVAILABLE, {
        dependency: UNAVAILABLE_DEPENDENCIES.SMTP,
        attemptId: challenge.id,
        ip: context.ip,
      });
      throw new LoginChallengeDeliveryFailedError({
        method: challenge.method,
        attemptId: challenge.id,
        retryAfterSeconds: this.policy.secondsUntilResend(
          challenge,
          new Date(),
        ),
      });
    }
    this.audit.record(AUTH_AUDIT_EVENTS.CHALLENGE_DISPATCHED, {
      userId: challenge.userId,
      attemptId: challenge.id,
      method: challenge.method,
    });
  }

  private inTransaction<T>(
    work: (manager: EntityManager) => Promise<T>,
  ): Promise<T> {
    return runInTransaction(this.dataSource, work, this.audit);
  }
}
