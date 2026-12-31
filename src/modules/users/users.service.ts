import { Injectable } from '@nestjs/common';
import {
  DataSource,
  QueryFailedError,
  type EntityManager,
  type Repository,
} from 'typeorm';
import {
  USER_STATUSES,
  type NewUser,
  type UserAccount,
  type UserActivation,
  type UserCredentials,
} from './user.contracts';
import { normalizeEmail } from './email';
import { UserEntity } from './user.entity';
import {
  UserActivationNotAllowedError,
  UserEmailTakenError,
} from './users.errors';

const PG_UNIQUE_VIOLATION = '23505';

function isUniqueViolation(error: unknown): boolean {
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

function toAccount(user: UserEntity): UserAccount {
  return { id: user.id, email: user.email, status: user.status };
}

function toAccountOrNull(user: UserEntity | null): UserAccount | null {
  return user ? toAccount(user) : null;
}

@Injectable()
export class UsersService {
  constructor(private readonly dataSource: DataSource) {}

  async findAccountById(id: string): Promise<UserAccount | null> {
    return toAccountOrNull(await this.repository().findOne({ where: { id } }));
  }

  async findAccountByEmail(
    rawEmail: string,
    manager?: EntityManager,
  ): Promise<UserAccount | null> {
    const email = normalizeEmail(rawEmail);
    const user = manager
      ? await manager.findOne(UserEntity, { where: { email } })
      : await this.repository().findOne({ where: { email } });
    return toAccountOrNull(user);
  }

  async findCredentialsByEmail(
    rawEmail: string,
  ): Promise<UserCredentials | null> {
    const user = await this.repository().findOne({
      where: { email: normalizeEmail(rawEmail) },
    });
    return user
      ? { ...toAccount(user), passwordHash: user.passwordHash }
      : null;
  }

  async lockAccountById(
    manager: EntityManager,
    id: string,
  ): Promise<UserAccount | null> {
    return toAccountOrNull(await this.lockEntity(manager, id));
  }

  async create(manager: EntityManager, user: NewUser): Promise<UserAccount> {
    try {
      const entity = manager.create(UserEntity, {
        ...user,
        email: normalizeEmail(user.email),
      });
      return toAccount(await manager.save(UserEntity, entity));
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new UserEmailTakenError();
      }
      throw error;
    }
  }

  async activate(
    manager: EntityManager,
    userId: string,
  ): Promise<UserActivation> {
    const user = await this.lockEntity(manager, userId);
    if (!user) {
      throw new UserActivationNotAllowedError();
    }
    if (user.status === USER_STATUSES.ACTIVE) {
      return { account: toAccount(user), activated: false };
    }
    if (user.status !== USER_STATUSES.PENDING) {
      throw new UserActivationNotAllowedError();
    }
    user.status = USER_STATUSES.ACTIVE;
    await manager.save(UserEntity, user);
    return { account: toAccount(user), activated: true };
  }

  private lockEntity(
    manager: EntityManager,
    id: string,
  ): Promise<UserEntity | null> {
    return manager.findOne(UserEntity, {
      where: { id },
      lock: { mode: 'pessimistic_write' },
    });
  }

  private repository(): Repository<UserEntity> {
    return this.dataSource.getRepository(UserEntity);
  }
}
