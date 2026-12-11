import { Inject, Injectable, Logger } from '@nestjs/common';
import { DataSource, EntityManager, QueryFailedError } from 'typeorm';
import { RegisterUserCommand } from '@auth/application/commands/register-user.command';
import {
  PASSWORD_HASHER_PORT,
  type PasswordHasherPort,
} from '@auth/application/ports/password-hasher.port';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import { VerificationAttemptEntity } from '@auth/domain/entities/verification-attempt.entity';
import {
  AuthDomainError,
  EmailAlreadyTakenError,
} from '@auth/domain/errors/auth.errors';
import { VerificationPolicy } from '@auth/domain/policies/verification.policy';
import { VerificationDispatchService } from './verification-dispatch.service';
import {
  toActiveUserResult,
  toConfirmationPendingResult,
  type RegistrationResult,
} from './registration.results';

const PG_UNIQUE_VIOLATION = '23505';

function isPgUniqueViolation(error: unknown): boolean {
  if (!(error instanceof QueryFailedError)) {
    return false;
  }
  const driverError: unknown = error.driverError;
  return (
    typeof driverError === 'object' &&
    driverError !== null &&
    'code' in driverError &&
    driverError.code === PG_UNIQUE_VIOLATION
  );
}

@Injectable()
export class RegistrationService {
  private readonly logger = new Logger(RegistrationService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly policy: VerificationPolicy,
    private readonly dispatcher: VerificationDispatchService,
    @Inject(PASSWORD_HASHER_PORT)
    private readonly passwordHasher: PasswordHasherPort,
  ) {}

  async execute(command: RegisterUserCommand): Promise<RegistrationResult> {
    try {
      return await this.register(command);
    } catch (error) {
      const reason =
        error instanceof AuthDomainError ? error.code : 'UNEXPECTED';
      this.logger.warn(`registration.failed reason=${reason}`);
      throw error;
    }
  }

  private async register(
    command: RegisterUserCommand,
  ): Promise<RegistrationResult> {
    const email = command.email.trim().toLowerCase();
    const passwordHash = await this.passwordHasher.hash(command.password);

    if (!this.policy.confirmationRequired) {
      const user = await this.dataSource.transaction((manager) =>
        this.createUser(manager, email, passwordHash, USER_STATUSES.ACTIVE),
      );
      this.logger.log(`registration.succeeded userId=${user.id}`);
      return toActiveUserResult(user);
    }

    const method = this.policy.method;
    const secret = this.dispatcher.issueSecret(method);
    const now = new Date();

    const { user, attempt } = await this.dataSource.transaction(
      async (manager) => {
        const user = await this.createUser(
          manager,
          email,
          passwordHash,
          USER_STATUSES.PENDING,
        );
        const attempt = await manager.save(
          VerificationAttemptEntity,
          manager.create(VerificationAttemptEntity, {
            userId: user.id,
            method,
            secretHmac: secret.hmac,
            failedAttempts: 0,
            maxAttempts: this.policy.maxAttemptsFor(method),
            expiresAt: this.policy.expiresAt(now),
            consumedAt: null,
            lastSentAt: now,
          }),
        );
        return { user, attempt };
      },
    );
    this.logger.log(
      `registration.pending userId=${user.id} attemptId=${attempt.id} method=${method}`,
    );

    await this.dispatcher.dispatch(attempt, user.email, secret.raw);

    return toConfirmationPendingResult(attempt, this.policy);
  }

  private async createUser(
    manager: EntityManager,
    email: string,
    passwordHash: string,
    status: UserStatus,
  ): Promise<UserEntity> {
    try {
      return await manager.save(
        UserEntity,
        manager.create(UserEntity, { email, passwordHash, status }),
      );
    } catch (error) {
      if (isPgUniqueViolation(error)) {
        throw new EmailAlreadyTakenError();
      }
      throw error;
    }
  }
}
