import { Inject, Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { VerifyRegistrationCodeCommand } from '@auth/application/commands/verify-registration-code.command';
import { VerifyRegistrationLinkCommand } from '@auth/application/commands/verify-registration-link.command';
import {
  HMAC_SECRET_PORT,
  type HmacSecretPort,
} from '@auth/application/ports/hmac-secret.port';
import { UserEntity, USER_STATUSES } from '@auth/domain/entities/user.entity';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
} from '@auth/domain/entities/verification-attempt.entity';
import {
  VerificationAttemptsExceededError,
  VerificationInvalidError,
  VerificationTokenInvalidError,
} from '@auth/domain/errors/auth.errors';

export type VerificationResult = {
  status: 'active';
  userId: string;
};

@Injectable()
export class VerificationService {
  constructor(
    private readonly dataSource: DataSource,
    @Inject(HMAC_SECRET_PORT)
    private readonly hmacSecret: HmacSecretPort,
  ) {}

  async verifyCode(
    command: VerifyRegistrationCodeCommand,
  ): Promise<VerificationResult> {
    const outcome = await this.dataSource.transaction(async (manager) => {
      const attempt = await manager.findOne(VerificationAttemptEntity, {
        where: { id: command.attemptId, method: VERIFICATION_METHODS.CODE },
        lock: { mode: 'pessimistic_write' },
      });
      console.debug('[verifyCode debug]', {
        command,
        found: Boolean(attempt),
        consumedAt: attempt?.consumedAt,
        expiresAt: attempt?.expiresAt,
        now: new Date(),
        ttlExpired: attempt ? attempt.expiresAt.getTime() <= Date.now() : null,
        failedAttempts: attempt?.failedAttempts,
        dbHmac: attempt?.secretHmac,
        candidateHmac: this.hmacSecret.computeHmacHex(command.code),
      });
      if (!attempt || attempt.consumedAt !== null) {
        return { ok: false as const, error: new VerificationInvalidError() };
      }

      if (attempt.expiresAt.getTime() <= Date.now()) {
        return { ok: false as const, error: new VerificationInvalidError() };
      }

      if (attempt.failedAttempts >= attempt.maxAttempts) {
        return {
          ok: false as const,
          error: new VerificationAttemptsExceededError(),
        };
      }

      const candidateHmac = this.hmacSecret.computeHmacHex(command.code);
      const isValid = this.hmacSecret.constantTimeEqualHex(
        attempt.secretHmac,
        candidateHmac,
      );

      if (!isValid) {
        attempt.failedAttempts += 1;
        await manager.save(VerificationAttemptEntity, attempt);

        if (attempt.failedAttempts >= attempt.maxAttempts) {
          return {
            ok: false as const,
            error: new VerificationAttemptsExceededError(),
          };
        }
        return { ok: false as const, error: new VerificationInvalidError() };
      }

      attempt.consumedAt = new Date();
      await manager.save(VerificationAttemptEntity, attempt);
      await manager.update(
        UserEntity,
        { id: attempt.userId },
        { status: USER_STATUSES.ACTIVE },
      );

      return { ok: true as const, userId: attempt.userId };
    });

    if (!outcome.ok) {
      throw outcome.error;
    }

    return { status: 'active', userId: outcome.userId };
  }

  async verifyLink(
    command: VerifyRegistrationLinkCommand,
  ): Promise<VerificationResult> {
    const tokenHmac = this.hmacSecret.computeHmacHex(command.token);

    return this.dataSource.transaction(async (manager) => {
      const attempt = await manager.findOne(VerificationAttemptEntity, {
        where: { secretHmac: tokenHmac, method: VERIFICATION_METHODS.LINK },
        lock: { mode: 'pessimistic_write' },
      });

      if (
        !attempt ||
        attempt.consumedAt !== null ||
        attempt.expiresAt.getTime() <= Date.now() ||
        !this.hmacSecret.constantTimeEqualHex(attempt.secretHmac, tokenHmac)
      ) {
        throw new VerificationTokenInvalidError();
      }

      attempt.consumedAt = new Date();
      await manager.save(VerificationAttemptEntity, attempt);
      await manager.update(
        UserEntity,
        { id: attempt.userId },
        { status: USER_STATUSES.ACTIVE },
      );

      return { status: 'active', userId: attempt.userId };
    });
  }
}
