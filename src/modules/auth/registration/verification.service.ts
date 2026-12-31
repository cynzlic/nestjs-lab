import { Injectable, Logger, Optional } from '@nestjs/common';
import { DataSource, EntityManager, IsNull } from 'typeorm';
import {
  USER_STATUSES,
  UserActivationNotAllowedError,
  UsersService,
  normalizeEmail,
  type UserAccount,
} from '@/modules/users';
import { VerificationAttemptEntity } from './verification-attempt.entity';
import {
  AuthDomainError,
  ResendCooldownError,
  ResendNotAvailableError,
  VerificationAttemptsExceededError,
  VerificationInvalidError,
} from '@auth/shared/auth.errors';
import { VerificationPolicy } from './verification.policy';
import { VerificationDispatchService } from './verification-dispatch.service';
import { runInTransaction } from '@auth/shared/database-transaction';
import {
  toActiveUserResult,
  toConfirmationPendingResult,
  type ActiveUserResult,
  type ConfirmationPendingResult,
  type RegistrationCodeInput,
} from './registration.results';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/shared/verification-method';
import { HmacSecretService } from './hmac-secret.service';
import { RolesService } from '@/modules/rbac';

type VerificationOutcome =
  | { ok: true; user: UserAccount; attemptId: string }
  | { ok: false; error: AuthDomainError; attemptId?: string };

@Injectable()
export class VerificationService {
  private readonly logger = new Logger(VerificationService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly users: UsersService,
    private readonly policy: VerificationPolicy,
    private readonly dispatcher: VerificationDispatchService,
    private readonly hmacSecret: HmacSecretService,
    @Optional()
    private readonly roles?: RolesService,
  ) {}

  async verifyCode(input: RegistrationCodeInput): Promise<ActiveUserResult> {
    const now = new Date();
    const outcome = await runInTransaction(
      this.dataSource,
      async (manager): Promise<VerificationOutcome> => {
        const attempt = await manager.findOne(VerificationAttemptEntity, {
          where: { id: input.attemptId, method: VERIFICATION_METHODS.OTP },
          lock: { mode: 'pessimistic_write' },
        });

        if (!attempt || !this.isUsable(attempt, now)) {
          return {
            ok: false,
            error: new VerificationInvalidError(),
            attemptId: attempt?.id,
          };
        }
        if (this.policy.isExhausted(attempt)) {
          return {
            ok: false,
            error: new VerificationAttemptsExceededError(),
            attemptId: attempt.id,
          };
        }

        const isValid = this.hmacSecret.constantTimeEqualHex(
          attempt.secretHmac,
          this.hmacSecret.computeHmacHex(input.code),
        );
        if (!isValid) {
          attempt.failedAttempts += 1;
          await manager.save(VerificationAttemptEntity, attempt);
          return {
            ok: false,
            error: new VerificationInvalidError(),
            attemptId: attempt.id,
          };
        }

        return this.consumeAndActivate(manager, attempt, now);
      },
    );

    return this.finish(outcome, VERIFICATION_METHODS.OTP);
  }

  async verifyLink(token: string): Promise<ActiveUserResult> {
    const now = new Date();
    const tokenHmac = this.hmacSecret.computeHmacHex(token);

    const outcome = await runInTransaction(
      this.dataSource,
      async (manager): Promise<VerificationOutcome> => {
        const attempt = await manager.findOne(VerificationAttemptEntity, {
          where: {
            secretHmac: tokenHmac,
            method: VERIFICATION_METHODS.MAGIC_LINK,
          },
          lock: { mode: 'pessimistic_write' },
        });

        if (!attempt || !this.isUsable(attempt, now)) {
          return {
            ok: false,
            error: new VerificationInvalidError(),
            attemptId: attempt?.id,
          };
        }

        return this.consumeAndActivate(manager, attempt, now);
      },
    );

    return this.finish(outcome, VERIFICATION_METHODS.MAGIC_LINK);
  }

  async resend(rawEmail: string): Promise<ConfirmationPendingResult> {
    const email = normalizeEmail(rawEmail);
    const now = new Date();

    let rotated: {
      attempt: VerificationAttemptEntity;
      to: string;
      rawSecret: string;
    };
    try {
      rotated = await runInTransaction(this.dataSource, async (manager) => {
        const user = await this.users.findAccountByEmail(email, manager);
        if (!user || user.status !== USER_STATUSES.PENDING) {
          throw new ResendNotAvailableError();
        }

        const attempt = await manager.findOne(VerificationAttemptEntity, {
          where: { userId: user.id, consumedAt: IsNull() },
          order: { createdAt: 'DESC' },
          lock: { mode: 'pessimistic_write' },
        });
        if (!attempt) {
          throw new ResendNotAvailableError();
        }

        const waitSeconds = this.policy.secondsUntilResend(attempt, now);
        if (waitSeconds > 0) {
          throw new ResendCooldownError(waitSeconds);
        }

        const secret = this.dispatcher.issueSecret(attempt.method);
        attempt.secretHmac = secret.hmac;
        attempt.failedAttempts = 0;
        attempt.expiresAt = this.policy.expiresAt(now);
        attempt.lastSentAt = now;
        await manager.save(VerificationAttemptEntity, attempt);

        return { attempt, to: user.email, rawSecret: secret.raw };
      });
    } catch (error) {
      const reason =
        error instanceof AuthDomainError ? error.code : 'UNEXPECTED';
      this.logger.warn(`verification.resend_failed reason=${reason}`);
      throw error;
    }

    this.logger.log(
      `verification.resent attemptId=${rotated.attempt.id} method=${rotated.attempt.method}`,
    );
    await this.dispatcher.dispatch(
      rotated.attempt,
      rotated.to,
      rotated.rawSecret,
    );

    return toConfirmationPendingResult(rotated.attempt, this.policy);
  }

  private isUsable(attempt: VerificationAttemptEntity, now: Date): boolean {
    return attempt.consumedAt === null && !this.policy.isExpired(attempt, now);
  }

  private async consumeAndActivate(
    manager: EntityManager,
    attempt: VerificationAttemptEntity,
    now: Date,
  ): Promise<VerificationOutcome> {
    const user = await this.users.lockAccountById(manager, attempt.userId);
    if (!user) {
      return this.invalid(attempt);
    }

    attempt.consumedAt = now;
    await manager.save(VerificationAttemptEntity, attempt);

    try {
      const { account, activated } = await this.users.activate(
        manager,
        user.id,
      );
      if (activated) {
        await this.roles?.assignDefaultRole(manager, account.id);
      }
      return { ok: true, user: account, attemptId: attempt.id };
    } catch (error) {
      if (error instanceof UserActivationNotAllowedError) {
        return this.invalid(attempt);
      }
      throw error;
    }
  }

  private invalid(attempt: VerificationAttemptEntity): VerificationOutcome {
    return {
      ok: false,
      error: new VerificationInvalidError(),
      attemptId: attempt.id,
    };
  }

  private finish(
    outcome: VerificationOutcome,
    method: VerificationMethod,
  ): ActiveUserResult {
    const attemptRef = outcome.attemptId ?? 'unknown';
    if (!outcome.ok) {
      this.logger.warn(
        `verification.failed method=${method} attemptId=${attemptRef} reason=${outcome.error.code}`,
      );
      throw outcome.error;
    }
    this.logger.log(
      `verification.succeeded method=${method} attemptId=${attemptRef} userId=${outcome.user.id}`,
    );
    return toActiveUserResult(outcome.user);
  }
}
