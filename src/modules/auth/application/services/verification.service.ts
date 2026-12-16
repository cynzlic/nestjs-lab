import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { DataSource, EntityManager, IsNull } from 'typeorm';
import { VerifyRegistrationCodeCommand } from '@auth/application/commands/verify-registration-code.command';
import { VerifyRegistrationLinkCommand } from '@auth/application/commands/verify-registration-link.command';
import { ResendVerificationCommand } from '@auth/application/commands/resend-verification.command';
import {
  HMAC_SECRET_PORT,
  type HmacSecretPort,
} from '@auth/application/ports/hmac-secret.port';
import {
  ROLE_ASSIGNER_PORT,
  type RoleAssignerPort,
} from '@auth/application/ports/role-assigner.port';
import { UserEntity, USER_STATUSES } from '@auth/domain/entities/user.entity';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
  type VerificationMethod,
} from '@auth/domain/entities/verification-attempt.entity';
import {
  AuthDomainError,
  ResendCooldownError,
  ResendNotAvailableError,
  VerificationAttemptsExceededError,
  VerificationInvalidError,
} from '@auth/domain/errors/auth.errors';
import { VerificationPolicy } from '@auth/domain/policies/verification.policy';
import { normalizeEmail } from '@auth/domain/policies/email.policy';
import { VerificationDispatchService } from './verification-dispatch.service';
import { runInTransaction } from './database-transaction';
import {
  toActiveUserResult,
  toConfirmationPendingResult,
  type ActiveUserResult,
  type ConfirmationPendingResult,
} from './registration.results';

type VerificationOutcome =
  | { ok: true; user: UserEntity; attemptId: string }
  | { ok: false; error: AuthDomainError; attemptId?: string };

@Injectable()
export class VerificationService {
  private readonly logger = new Logger(VerificationService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly policy: VerificationPolicy,
    private readonly dispatcher: VerificationDispatchService,
    @Inject(HMAC_SECRET_PORT)
    private readonly hmacSecret: HmacSecretPort,
    @Optional()
    @Inject(ROLE_ASSIGNER_PORT)
    private readonly roleAssigner?: RoleAssignerPort,
  ) {}

  async verifyCode(
    command: VerifyRegistrationCodeCommand,
  ): Promise<ActiveUserResult> {
    const now = new Date();
    const outcome = await runInTransaction(
      this.dataSource,
      async (manager): Promise<VerificationOutcome> => {
        const attempt = await manager.findOne(VerificationAttemptEntity, {
          where: { id: command.attemptId, method: VERIFICATION_METHODS.OTP },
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
          this.hmacSecret.computeHmacHex(command.code),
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

  async verifyLink(
    command: VerifyRegistrationLinkCommand,
  ): Promise<ActiveUserResult> {
    const now = new Date();
    const tokenHmac = this.hmacSecret.computeHmacHex(command.token);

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

  async resend(
    command: ResendVerificationCommand,
  ): Promise<ConfirmationPendingResult> {
    const email = normalizeEmail(command.email);
    const now = new Date();

    let rotated: {
      attempt: VerificationAttemptEntity;
      to: string;
      rawSecret: string;
    };
    try {
      rotated = await runInTransaction(this.dataSource, async (manager) => {
        const user = await manager.findOne(UserEntity, { where: { email } });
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
    const user = await manager.findOne(UserEntity, {
      where: { id: attempt.userId },
      lock: { mode: 'pessimistic_write' },
    });
    if (!user) {
      return {
        ok: false,
        error: new VerificationInvalidError(),
        attemptId: attempt.id,
      };
    }

    attempt.consumedAt = now;
    await manager.save(VerificationAttemptEntity, attempt);

    if (
      user.status !== USER_STATUSES.PENDING &&
      user.status !== USER_STATUSES.ACTIVE
    ) {
      return {
        ok: false,
        error: new VerificationInvalidError(),
        attemptId: attempt.id,
      };
    }

    if (user.status === USER_STATUSES.PENDING) {
      user.status = USER_STATUSES.ACTIVE;
      await manager.save(UserEntity, user);
      await this.roleAssigner?.assignDefaultRole(manager, user.id);
    }

    return { ok: true, user, attemptId: attempt.id };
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
