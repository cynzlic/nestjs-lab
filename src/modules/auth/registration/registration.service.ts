import { Injectable, Logger, Optional } from '@nestjs/common';
import { DataSource, type EntityManager } from 'typeorm';
import {
  USER_STATUSES,
  UserEmailTakenError,
  UsersService,
  normalizeEmail,
  type UserAccount,
  type NewUserStatus,
} from '@/modules/users';
import { RolesService } from '@/modules/rbac';
import {
  AuthDomainError,
  EmailAlreadyTakenError,
} from '@auth/shared/auth.errors';
import { runInTransaction } from '@auth/shared/database-transaction';
import { PasswordHasher } from '@auth/shared/password-hasher';
import { VerificationAttemptEntity } from './verification-attempt.entity';
import { VerificationPolicy } from './verification.policy';
import { VerificationDispatchService } from './verification-dispatch.service';
import {
  toActiveUserResult,
  toConfirmationPendingResult,
  type RegistrationInput,
  type RegistrationResult,
} from './registration.results';

@Injectable()
export class RegistrationService {
  private readonly logger = new Logger(RegistrationService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly users: UsersService,
    private readonly policy: VerificationPolicy,
    private readonly dispatcher: VerificationDispatchService,
    private readonly passwordHasher: PasswordHasher,
    @Optional()
    private readonly roles?: RolesService,
  ) {}

  async register(input: RegistrationInput): Promise<RegistrationResult> {
    try {
      return await this.registerUser(input);
    } catch (error) {
      const reason =
        error instanceof AuthDomainError ? error.code : 'UNEXPECTED';
      this.logger.warn(`registration.failed reason=${reason}`);
      throw error;
    }
  }

  private async registerUser(
    input: RegistrationInput,
  ): Promise<RegistrationResult> {
    const email = normalizeEmail(input.email);
    const passwordHash = await this.passwordHasher.hash(input.password);

    if (!this.policy.confirmationRequired) {
      const user = await runInTransaction(this.dataSource, async (manager) => {
        const created = await this.createUser(
          manager,
          email,
          passwordHash,
          USER_STATUSES.ACTIVE,
        );
        await this.roles?.assignDefaultRole(manager, created.id);
        return created;
      });
      this.logger.log(`registration.succeeded userId=${user.id}`);
      return toActiveUserResult(user);
    }

    const method = this.policy.method;
    const secret = this.dispatcher.issueSecret(method);
    const now = new Date();

    const { user, attempt } = await runInTransaction(
      this.dataSource,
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
    status: NewUserStatus,
  ): Promise<UserAccount> {
    try {
      return await this.users.create(manager, { email, passwordHash, status });
    } catch (error) {
      if (error instanceof UserEmailTakenError) {
        throw new EmailAlreadyTakenError();
      }
      throw error;
    }
  }
}
