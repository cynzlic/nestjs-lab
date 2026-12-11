import { QueryFailedError, type DataSource } from 'typeorm';
import type { ConfigService } from '@/core/config/config.service';
import type { PasswordHasherPort } from '@auth/application/ports/password-hasher.port';
import type { RoleAssignerPort } from '@auth/application/ports/role-assigner.port';
import { RegisterUserCommand } from '@auth/application/commands/register-user.command';
import { UserEntity, USER_STATUSES } from '@auth/domain/entities/user.entity';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
} from '@auth/domain/entities/verification-attempt.entity';
import {
  EmailAlreadyTakenError,
  MailDeliveryFailedError,
} from '@auth/domain/errors/auth.errors';
import { VerificationPolicy } from '@auth/domain/policies/verification.policy';
import { RegistrationService } from './registration.service';
import type { VerificationDispatchService } from './verification-dispatch.service';

const PASSWORD = '  Pass1word  ';
const HASH = '$argon2id$v=19$hash';

function setup(confirmationRequired: boolean, rbacConnected = true) {
  const saved: unknown[] = [];
  const manager = {
    create: jest.fn((entity: new () => object, values: object) =>
      Object.assign(new entity(), values),
    ),
    save: jest.fn((entity: unknown, value: Record<string, unknown>) => {
      const id = entity === UserEntity ? 'user-1' : 'attempt-1';
      const stored = Object.assign(value, { id });
      saved.push(stored);
      return Promise.resolve(stored);
    }),
  };
  // Rows written inside a transaction count as committed only if the callback succeeds,
  // so a thrown error behaves like a rollback.
  const committed: unknown[] = [];
  const events: string[] = [];
  const transaction = jest.fn(
    async (work: (m: typeof manager) => Promise<unknown>) => {
      const start = saved.length;
      const result = await work(manager);
      committed.push(...saved.slice(start));
      events.push('commit');
      return result;
    },
  );
  const dataSource = { transaction } as unknown as DataSource;

  const config = {
    get: jest.fn((key: string) =>
      key === 'REGISTRATION_CONFIRMATION_REQUIRED'
        ? String(confirmationRequired)
        : VERIFICATION_METHODS.OTP,
    ),
  } as unknown as ConfigService;

  const hash = jest.fn(() => Promise.resolve(HASH));
  const hasher: PasswordHasherPort = { hash, verify: jest.fn() };
  const dispatcher = {
    issueSecret: jest.fn(() => ({ raw: '123456', hmac: 'hmac:123456' })),
    dispatch: jest.fn(() => {
      events.push('dispatch');
      return Promise.resolve();
    }),
  };

  const roleAssigner = {
    assignDefaultRole: jest.fn(() => Promise.resolve()),
  } satisfies RoleAssignerPort;

  const service = new RegistrationService(
    dataSource,
    new VerificationPolicy(config),
    dispatcher as unknown as VerificationDispatchService,
    hasher,
    rbacConnected ? roleAssigner : undefined,
  );

  return {
    service,
    manager,
    dispatcher,
    hash,
    saved,
    committed,
    events,
    transaction,
    roleAssigner,
  };
}

describe('RegistrationService', () => {
  it('normalizes email (trim + lowercase, keeps +tag) and hashes the password as given', async () => {
    const { service, hash, saved } = setup(false);

    await service.execute(
      new RegisterUserCommand('  User+Tag@Example.COM ', PASSWORD),
    );

    expect(hash).toHaveBeenCalledWith(PASSWORD);
    expect(saved[0]).toMatchObject({ email: 'user+tag@example.com' });
  });

  it('confirmation off: creates an active user and returns only id, email, status', async () => {
    const { service, saved, dispatcher, manager, transaction } = setup(false);

    const result = await service.execute(
      new RegisterUserCommand('user@example.com', PASSWORD),
    );

    expect(result).toEqual({
      id: 'user-1',
      email: 'user@example.com',
      status: 'active',
    });
    expect(saved).toHaveLength(1);
    expect(saved[0]).toMatchObject({ status: USER_STATUSES.ACTIVE });
    expect(manager.save.mock.calls).toHaveLength(1);
    expect(transaction).toHaveBeenCalledTimes(1);
    expect(dispatcher.dispatch).not.toHaveBeenCalled();
    expect(JSON.stringify(result)).not.toContain(HASH);
  });

  it('confirmation off + RBAC: assigns the user role on the same transaction manager, after the user insert', async () => {
    const { service, manager, roleAssigner, transaction } = setup(false);

    await service.execute(
      new RegisterUserCommand('user@example.com', PASSWORD),
    );

    expect(transaction).toHaveBeenCalledTimes(1);
    expect(roleAssigner.assignDefaultRole).toHaveBeenCalledWith(
      manager,
      'user-1',
    );
    expect(
      roleAssigner.assignDefaultRole.mock.invocationCallOrder[0],
    ).toBeGreaterThan(manager.save.mock.invocationCallOrder[0]);
  });

  it('confirmation off + RBAC: a role failure rolls back the user insert', async () => {
    const { service, roleAssigner, saved, committed } = setup(false);
    roleAssigner.assignDefaultRole.mockRejectedValueOnce(
      new Error('role missing'),
    );

    await expect(
      service.execute(new RegisterUserCommand('user@example.com', PASSWORD)),
    ).rejects.toThrow('role missing');
    expect(saved).toHaveLength(1);
    expect(committed).toHaveLength(0);
  });

  it('confirmation off without RBAC: still creates an active user', async () => {
    const { service } = setup(false, false);

    await expect(
      service.execute(new RegisterUserCommand('user@example.com', PASSWORD)),
    ).resolves.toMatchObject({ status: USER_STATUSES.ACTIVE });
  });

  it('confirmation on: pending user gets no role', async () => {
    const { service, roleAssigner } = setup(true);

    await service.execute(
      new RegisterUserCommand('user@example.com', PASSWORD),
    );

    expect(roleAssigner.assignDefaultRole).not.toHaveBeenCalled();
  });

  it('duplicate email: no role is assigned', async () => {
    const { service, manager, roleAssigner } = setup(false);
    manager.save.mockRejectedValueOnce(
      new QueryFailedError('INSERT', [], { code: '23505' } as unknown as Error),
    );

    await expect(
      service.execute(new RegisterUserCommand('user@example.com', PASSWORD)),
    ).rejects.toBeInstanceOf(EmailAlreadyTakenError);
    expect(roleAssigner.assignDefaultRole).not.toHaveBeenCalled();
  });

  it('confirmation on: saves a pending user and attempt, sends the code, returns the 202 body', async () => {
    const { service, saved, dispatcher } = setup(true);
    const before = Date.now();

    const result = await service.execute(
      new RegisterUserCommand('user@example.com', PASSWORD),
    );

    expect(saved[0]).toMatchObject({ status: USER_STATUSES.PENDING });
    const { expiresAt } = saved[1] as VerificationAttemptEntity;
    expect(expiresAt.getTime() - before).toBeGreaterThanOrEqual(600_000);
    expect(expiresAt.getTime() - Date.now()).toBeLessThanOrEqual(600_000);
    expect(saved[1]).toBeInstanceOf(VerificationAttemptEntity);
    expect(saved[1]).toMatchObject({
      method: VERIFICATION_METHODS.OTP,
      secretHmac: 'hmac:123456',
      failedAttempts: 0,
      maxAttempts: 5,
      consumedAt: null,
    });
    expect(dispatcher.dispatch).toHaveBeenCalledWith(
      saved[1],
      'user@example.com',
      '123456',
    );
    expect(result).toEqual({
      confirmationRequired: true,
      method: VERIFICATION_METHODS.OTP,
      attemptId: 'attempt-1',
      expiresInSeconds: 600,
      resendAfterSeconds: 60,
    });
    expect(JSON.stringify(result)).not.toMatch(/123456|hmac|argon2/);
  });

  it('mail failure: throws 503 after the pending user and attempt were committed', async () => {
    const { service, committed, dispatcher, events } = setup(true);
    dispatcher.dispatch.mockImplementationOnce(() => {
      events.push('dispatch');
      return Promise.reject(new MailDeliveryFailedError());
    });

    await expect(
      service.execute(new RegisterUserCommand('user@example.com', PASSWORD)),
    ).rejects.toBeInstanceOf(MailDeliveryFailedError);

    expect(events).toEqual(['commit', 'dispatch']);
    expect(committed).toHaveLength(2);
    expect(committed[0]).toMatchObject({ status: USER_STATUSES.PENDING });
    expect(committed[1]).toBeInstanceOf(VerificationAttemptEntity);
  });

  it('maps a unique email violation (also for a pending user) to EmailAlreadyTakenError (409), not a 500', async () => {
    const { service, manager } = setup(true);
    manager.save.mockRejectedValueOnce(
      new QueryFailedError('INSERT', [], { code: '23505' } as unknown as Error),
    );

    await expect(
      service.execute(new RegisterUserCommand('user@example.com', PASSWORD)),
    ).rejects.toBeInstanceOf(EmailAlreadyTakenError);
  });
});
