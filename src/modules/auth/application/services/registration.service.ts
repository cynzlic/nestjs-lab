import { Inject, Injectable } from '@nestjs/common';
import { DataSource, EntityManager, QueryFailedError } from 'typeorm';
import { RegisterUserCommand } from '@auth/application/commands/register-user.command';
import {
  PASSWORD_HASHER_PORT,
  type PasswordHasherPort,
} from '@auth/application/ports/password-hasher.port';
import {
  MAIL_SENDER_PORT,
  type MailSenderPort,
} from '@auth/application/ports/mail-sender.port';
import {
  HMAC_SECRET_PORT,
  type HmacSecretPort,
} from '@auth/application/ports/hmac-secret.port';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
} from '@auth/domain/entities/verification-attempt.entity';
import { EmailAlreadyTakenError } from '@auth/domain/errors/auth.errors';
import { VerificationPolicy } from '@auth/domain/policies/verification.policy';

export type PendingVerificationResult =
  | {
      status: 'pending_verification';
      verificationMethod: typeof VERIFICATION_METHODS.CODE;
      attemptId: string;
      expiresInSec: number;
    }
  | {
      status: 'pending_verification';
      verificationMethod: typeof VERIFICATION_METHODS.LINK;
      expiresInSec: number;
    };

export type RegistrationResult =
  | { status: 'active'; userId: string }
  | PendingVerificationResult;

function isPgUniqueViolation(error: unknown): boolean {
  if (!(error instanceof QueryFailedError)) {
    return false;
  }

  const driverError: unknown = error.driverError;
  if (!driverError || typeof driverError !== 'object') {
    return false;
  }

  if (!('code' in driverError)) {
    return false;
  }

  return driverError.code === '23505';
}

@Injectable()
export class RegistrationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly policy: VerificationPolicy,
    @Inject(PASSWORD_HASHER_PORT)
    private readonly passwordHasher: PasswordHasherPort,
    @Inject(MAIL_SENDER_PORT)
    private readonly mailSender: MailSenderPort,
    @Inject(HMAC_SECRET_PORT)
    private readonly hmacSecret: HmacSecretPort,
  ) {}

  async execute(command: RegisterUserCommand): Promise<RegistrationResult> {
    const normalizedEmail = command.email.trim().toLowerCase();
    const passwordHash = await this.passwordHasher.hash(command.password);

    if (this.policy.mode === 'none') {
      const user = await this.createUser(
        this.dataSource.manager,
        normalizedEmail,
        passwordHash,
        USER_STATUSES.ACTIVE,
      );
      return { status: 'active', userId: user.id };
    }

    return this.dataSource.transaction(async (manager) => {
      const user = await this.createUser(
        manager,
        normalizedEmail,
        passwordHash,
        USER_STATUSES.PENDING,
      );

      const isCode = this.policy.mode === VERIFICATION_METHODS.CODE;
      const rawSecret = isCode
        ? this.hmacSecret.generateSixDigitCode()
        : this.hmacSecret.generateLinkToken();

      const attempt = manager.create(VerificationAttemptEntity, {
        userId: user.id,
        method: isCode ? VERIFICATION_METHODS.CODE : VERIFICATION_METHODS.LINK,
        secretHmac: this.hmacSecret.computeHmacHex(rawSecret),
        failedAttempts: 0,
        maxAttempts: isCode ? this.policy.maxCodeAttempts : 1,
        expiresAt: this.policy.expiresAt(),
        consumedAt: null,
      });

      await manager.save(VerificationAttemptEntity, attempt);

      if (isCode) {
        await this.mailSender.sendVerificationCode({
          to: user.email,
          code: rawSecret,
          attemptId: attempt.id,
        });
        return {
          status: 'pending_verification',
          verificationMethod: VERIFICATION_METHODS.CODE,
          attemptId: attempt.id,
          expiresInSec: this.policy.ttlSec,
        };
      }

      await this.mailSender.sendVerificationLink({
        to: user.email,
        token: rawSecret,
      });

      return {
        status: 'pending_verification',
        verificationMethod: VERIFICATION_METHODS.LINK,
        expiresInSec: this.policy.ttlSec,
      };
    });
  }

  private async createUser(
    manager: EntityManager,
    email: string,
    passwordHash: string,
    status: UserStatus,
  ): Promise<UserEntity> {
    try {
      const user = manager.create(UserEntity, { email, passwordHash, status });
      return await manager.save(UserEntity, user);
    } catch (error) {
      if (isPgUniqueViolation(error)) {
        throw new EmailAlreadyTakenError();
      }
      throw error;
    }
  }
}
