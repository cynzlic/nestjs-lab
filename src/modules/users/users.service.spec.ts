import { QueryFailedError, type DataSource, type EntityManager } from 'typeorm';
import { USER_STATUSES, type UserStatus } from './user.contracts';
import { UserEntity } from './user.entity';
import {
  UserActivationNotAllowedError,
  UserEmailTakenError,
} from './users.errors';
import { UsersService } from './users.service';

function makeUser(status: UserStatus): UserEntity {
  return Object.assign(new UserEntity(), {
    id: 'user-1',
    email: 'user@example.com',
    passwordHash: 'hash',
    status,
  });
}

function setup(stored: UserEntity | null) {
  const findOne = jest.fn().mockResolvedValue(stored);
  const dataSource = {
    getRepository: () => ({ findOne }),
  } as unknown as DataSource;
  const manager = {
    findOne: jest.fn().mockResolvedValue(stored),
    create: jest.fn((_target: unknown, value: object) =>
      Object.assign(new UserEntity(), value),
    ),
    save: jest.fn((_target: unknown, value: UserEntity) =>
      Promise.resolve(Object.assign(value, { id: value.id ?? 'user-1' })),
    ),
  };
  return {
    service: new UsersService(dataSource),
    findOne,
    manager,
    em: manager as unknown as EntityManager,
  };
}

describe('UsersService', () => {
  it('returns accounts without the password hash', async () => {
    const { service } = setup(makeUser(USER_STATUSES.ACTIVE));

    const account = await service.findAccountById('user-1');

    expect(account).toEqual({
      id: 'user-1',
      email: 'user@example.com',
      status: USER_STATUSES.ACTIVE,
    });
    expect(account).not.toHaveProperty('passwordHash');
  });

  it('returns credentials with the password hash only from the dedicated lookup', async () => {
    const { service, findOne } = setup(makeUser(USER_STATUSES.ACTIVE));

    const credentials =
      await service.findCredentialsByEmail('user@example.com');

    expect(findOne).toHaveBeenCalledWith({
      where: { email: 'user@example.com' },
    });
    expect(credentials?.passwordHash).toBe('hash');
  });

  it('returns null for missing users', async () => {
    const { service, em } = setup(null);

    await expect(service.findAccountById('x')).resolves.toBeNull();
    await expect(
      service.findCredentialsByEmail('x@example.com'),
    ).resolves.toBeNull();
    await expect(service.lockAccountById(em, 'x')).resolves.toBeNull();
  });

  it('uses the supplied manager for transactional email lookups', async () => {
    const { service, manager, em, findOne } = setup(
      makeUser(USER_STATUSES.PENDING),
    );

    await service.findAccountByEmail('user@example.com', em);

    expect(manager.findOne).toHaveBeenCalledWith(UserEntity, {
      where: { email: 'user@example.com' },
    });
    expect(findOne).not.toHaveBeenCalled();
  });

  it('locks the row pessimistically', async () => {
    const { service, manager, em } = setup(makeUser(USER_STATUSES.ACTIVE));

    await service.lockAccountById(em, 'user-1');

    expect(manager.findOne).toHaveBeenCalledWith(UserEntity, {
      where: { id: 'user-1' },
      lock: { mode: 'pessimistic_write' },
    });
  });

  it('creates a user and returns its account without the hash', async () => {
    const { service, em } = setup(null);

    const account = await service.create(em, {
      email: 'user@example.com',
      passwordHash: 'hash',
      status: USER_STATUSES.PENDING,
    });

    expect(account).toEqual({
      id: 'user-1',
      email: 'user@example.com',
      status: USER_STATUSES.PENDING,
    });
  });

  it('maps a unique violation to UserEmailTakenError', async () => {
    const { service, manager, em } = setup(null);
    manager.save.mockRejectedValue(
      new QueryFailedError('INSERT', [], { code: '23505' } as never),
    );

    await expect(
      service.create(em, {
        email: 'user@example.com',
        passwordHash: 'hash',
        status: USER_STATUSES.ACTIVE,
      }),
    ).rejects.toBeInstanceOf(UserEmailTakenError);
  });

  it('rethrows other persistence errors unchanged', async () => {
    const { service, manager, em } = setup(null);
    const failure = new Error('connection lost');
    manager.save.mockRejectedValue(failure);

    await expect(
      service.create(em, {
        email: 'user@example.com',
        passwordHash: 'hash',
        status: USER_STATUSES.ACTIVE,
      }),
    ).rejects.toBe(failure);
  });

  it('activates a pending user', async () => {
    const user = makeUser(USER_STATUSES.PENDING);
    const { service, manager, em } = setup(user);

    const result = await service.activate(em, 'user-1');

    expect(result).toEqual({
      activated: true,
      account: {
        id: 'user-1',
        email: 'user@example.com',
        status: USER_STATUSES.ACTIVE,
      },
    });
    expect(manager.save).toHaveBeenCalledWith(UserEntity, user);
  });

  it('treats an already active user as a no-op', async () => {
    const { service, manager, em } = setup(makeUser(USER_STATUSES.ACTIVE));

    const result = await service.activate(em, 'user-1');

    expect(result.activated).toBe(false);
    expect(manager.save).not.toHaveBeenCalled();
  });

  it.each([
    USER_STATUSES.BLOCKED,
    USER_STATUSES.DELETING,
    USER_STATUSES.DELETED,
  ])('refuses to activate a %s user', async (status) => {
    const { service, manager, em } = setup(makeUser(status));

    await expect(service.activate(em, 'user-1')).rejects.toBeInstanceOf(
      UserActivationNotAllowedError,
    );
    expect(manager.save).not.toHaveBeenCalled();
  });

  it('refuses to activate a missing user', async () => {
    const { service, em } = setup(null);

    await expect(service.activate(em, 'user-1')).rejects.toBeInstanceOf(
      UserActivationNotAllowedError,
    );
  });

  it('normalizes the email on every lookup and on create', async () => {
    const { service, manager, em, findOne } = setup(
      makeUser(USER_STATUSES.ACTIVE),
    );

    await service.findCredentialsByEmail('  User@Example.COM ');
    await service.findAccountByEmail(' USER@example.com', em);
    await service.create(em, {
      email: ' New+Tag@Example.com ',
      passwordHash: 'hash',
      status: USER_STATUSES.PENDING,
    });

    expect(findOne).toHaveBeenCalledWith({
      where: { email: 'user@example.com' },
    });
    expect(manager.findOne).toHaveBeenCalledWith(UserEntity, {
      where: { email: 'user@example.com' },
    });
    expect(manager.create).toHaveBeenCalledWith(
      UserEntity,
      expect.objectContaining({ email: 'new+tag@example.com' }),
    );
  });
});
