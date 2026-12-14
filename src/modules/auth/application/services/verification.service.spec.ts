import { FindOperator, type DataSource, type FindOneOptions } from 'typeorm';
import type { ConfigService } from '@/core/config/config.service';
import type { HmacSecretPort } from '@auth/application/ports/hmac-secret.port';
import type { RoleAssignerPort } from '@auth/application/ports/role-assigner.port';
import { VerifyRegistrationCodeCommand } from '@auth/application/commands/verify-registration-code.command';
import { VerifyRegistrationLinkCommand } from '@auth/application/commands/verify-registration-link.command';
import { ResendVerificationCommand } from '@auth/application/commands/resend-verification.command';
import { UserEntity, USER_STATUSES } from '@auth/domain/entities/user.entity';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
  type VerificationMethod,
} from '@auth/domain/entities/verification-attempt.entity';
import {
  MailDeliveryFailedError,
  ResendCooldownError,
  ResendNotAvailableError,
  ServiceUnavailableError,
  VerificationAttemptsExceededError,
  VerificationInvalidError,
} from '@auth/domain/errors/auth.errors';
import { VerificationPolicy } from '@auth/domain/policies/verification.policy';
import { VerificationService } from './verification.service';
import type { VerificationDispatchService } from './verification-dispatch.service';

const CODE = '123456';
const hmac = (secret: string) => `hmac:${secret}`;

function makeAttempt(
  overrides: Partial<VerificationAttemptEntity> = {},
): VerificationAttemptEntity {
  return Object.assign(new VerificationAttemptEntity(), {
    id: 'attempt-1',
    userId: 'user-1',
    method: VERIFICATION_METHODS.OTP,
    secretHmac: hmac(CODE),
    failedAttempts: 0,
    maxAttempts: 5,
    expiresAt: new Date(Date.now() + 600_000),
    consumedAt: null,
    lastSentAt: new Date(Date.now() - 120_000),
    createdAt: new Date(),
    ...overrides,
  });
}

function makeUser(overrides: Partial<UserEntity> = {}): UserEntity {
  return Object.assign(new UserEntity(), {
    id: 'user-1',
    email: 'user@example.com',
    passwordHash: '$argon2id$secret-hash',
    status: USER_STATUSES.PENDING,
    ...overrides,
  });
}

function clone<T extends object>(row: T | null): T | null {
  if (!row) {
    return null;
  }
  return Object.assign(
    Object.create(Object.getPrototypeOf(row) as object) as T,
    structuredClone({ ...row }),
  );
}

// Applies equality and IsNull() filters so lookups by id, method or token HMAC behave like the DB.
function matchesWhere<T extends object>(
  row: T | null,
  where: FindOneOptions<object>['where'],
): T | null {
  if (!row || !where || Array.isArray(where)) {
    return row;
  }
  for (const [key, expected] of Object.entries(where)) {
    const actual = (row as Record<string, unknown>)[key];
    if (expected instanceof FindOperator) {
      if (expected.type === 'isNull' && actual !== null) {
        return null;
      }
      continue;
    }
    if (actual !== expected) {
      return null;
    }
  }
  return row;
}

function setup(
  configMethod: VerificationMethod = VERIFICATION_METHODS.OTP,
  confirmationRequired = true,
) {
  let attempt: VerificationAttemptEntity | null = makeAttempt();
  let user: UserEntity | null = makeUser();

  const manager = {
    findOne: jest.fn((entity: unknown, options: FindOneOptions<object>) =>
      Promise.resolve(
        matchesWhere(entity === UserEntity ? user : attempt, options.where),
      ),
    ),
    save: jest.fn((_entity: unknown, value: unknown) => Promise.resolve(value)),
  };
  // A thrown error restores the rows as they were before the transaction (rollback).
  const dataSource = {
    transaction: jest.fn(
      async (work: (m: typeof manager) => Promise<unknown>) => {
        const before = { attempt: clone(attempt), user: clone(user) };
        try {
          return await work(manager);
        } catch (error) {
          attempt = before.attempt;
          user = before.user;
          throw error;
        }
      },
    ),
  } as unknown as DataSource;

  const config = {
    get: jest.fn((key: string) =>
      key === 'REGISTRATION_CONFIRMATION_METHOD'
        ? configMethod
        : String(confirmationRequired),
    ),
  } as unknown as ConfigService;

  const hmacSecret: HmacSecretPort = {
    generateSixDigitCode: jest.fn(),
    generateLinkToken: jest.fn(),
    computeHmacHex: jest.fn(hmac),
    constantTimeEqualHex: jest.fn((a: string, b: string) => a === b),
  };

  const dispatcher = {
    issueSecret: jest.fn(() => ({ raw: '654321', hmac: hmac('654321') })),
    dispatch: jest.fn(() => Promise.resolve()),
  };

  const roleAssigner = {
    assignDefaultRole: jest.fn(() => Promise.resolve()),
  } satisfies RoleAssignerPort;

  const service = new VerificationService(
    dataSource,
    new VerificationPolicy(config),
    dispatcher as unknown as VerificationDispatchService,
    hmacSecret,
    roleAssigner,
  );

  return {
    service,
    manager,
    dispatcher,
    roleAssigner,
    getAttempt: () => attempt!,
    setAttempt: (a: VerificationAttemptEntity | null) => (attempt = a),
    getUser: () => user!,
    setUser: (u: UserEntity | null) => (user = u),
  };
}

const confirmCode = (code: string) =>
  new VerifyRegistrationCodeCommand('attempt-1', code);

const TOKEN = 'L'.repeat(43);
const linkCommand = (token = TOKEN) => new VerifyRegistrationLinkCommand(token);

describe('VerificationService', () => {
  describe('verifyCode (OTP)', () => {
    it('activates the user and returns id, email and status only', async () => {
      const { service, getAttempt, getUser } = setup();

      const result = await service.verifyCode(confirmCode(CODE));

      expect(result).toEqual({
        id: 'user-1',
        email: 'user@example.com',
        status: 'active',
      });
      expect(getUser().status).toBe(USER_STATUSES.ACTIVE);
      expect(getAttempt().consumedAt).toBeInstanceOf(Date);
    });

    it.each([
      USER_STATUSES.BLOCKED,
      USER_STATUSES.DELETING,
      USER_STATUSES.DELETED,
    ])(
      'rejects a correct code for a %s user with 400 and consumes the attempt',
      async (status) => {
        const { service, getAttempt, getUser, setUser, roleAssigner } = setup();
        setUser(makeUser({ status }));

        await expect(service.verifyCode(confirmCode(CODE))).rejects.toThrow(
          VerificationInvalidError,
        );

        expect(getUser().status).toBe(status);
        expect(getAttempt().consumedAt).toBeInstanceOf(Date);
        expect(roleAssigner.assignDefaultRole).not.toHaveBeenCalled();
      },
    );

    it('maps a database outage to 503 service_unavailable', async () => {
      const { service, manager } = setup();
      manager.findOne.mockRejectedValueOnce(
        Object.assign(new Error('connect ECONNREFUSED'), {
          code: 'ECONNREFUSED',
        }),
      );

      await expect(service.verifyCode(confirmCode(CODE))).rejects.toThrow(
        ServiceUnavailableError,
      );
    });

    it('RBAC: assigns the user role inside the activating transaction', async () => {
      const { service, manager, roleAssigner } = setup();

      await service.verifyCode(confirmCode(CODE));

      expect(roleAssigner.assignDefaultRole).toHaveBeenCalledTimes(1);
      expect(roleAssigner.assignDefaultRole).toHaveBeenCalledWith(
        manager,
        'user-1',
      );
    });

    it('RBAC: a role failure rolls back activation (no active user without a role)', async () => {
      const { service, roleAssigner, getUser, getAttempt } = setup();
      roleAssigner.assignDefaultRole.mockRejectedValueOnce(
        new Error('role missing'),
      );

      await expect(service.verifyCode(confirmCode(CODE))).rejects.toThrow(
        'role missing',
      );
      expect(getUser().status).toBe(USER_STATUSES.PENDING);
      expect(getAttempt().consumedAt).toBeNull();
    });

    it('looks the attempt up by attemptId and OTP method under a row lock', async () => {
      const { service, manager } = setup();

      await service.verifyCode(confirmCode(CODE));

      expect(manager.findOne).toHaveBeenCalledWith(VerificationAttemptEntity, {
        where: { id: 'attempt-1', method: VERIFICATION_METHODS.OTP },
        lock: { mode: 'pessimistic_write' },
      });
    });

    it('does not accept a code for a magic-link attempt', async () => {
      const { service, setAttempt, getUser } = setup();
      setAttempt(makeAttempt({ method: VERIFICATION_METHODS.MAGIC_LINK }));

      await expect(
        service.verifyCode(confirmCode(CODE)),
      ).rejects.toBeInstanceOf(VerificationInvalidError);
      expect(getUser().status).toBe(USER_STATUSES.PENDING);
    });

    it('RBAC: does not assign a role on wrong codes', async () => {
      const { service, roleAssigner } = setup();

      await expect(
        service.verifyCode(confirmCode('000000')),
      ).rejects.toBeInstanceOf(VerificationInvalidError);

      expect(roleAssigner.assignDefaultRole).not.toHaveBeenCalled();
    });

    it('RBAC: does not re-assign a role to an already active user', async () => {
      const { service, setUser, roleAssigner } = setup();
      setUser(makeUser({ status: USER_STATUSES.ACTIVE }));

      await service.verifyCode(confirmCode(CODE));

      expect(roleAssigner.assignDefaultRole).not.toHaveBeenCalled();
    });

    it('rejects wrong codes 1-5 with 400 and exhausts the attempt on the 5th', async () => {
      const { service, getAttempt } = setup();

      for (let i = 1; i <= 5; i += 1) {
        await expect(
          service.verifyCode(confirmCode('000000')),
        ).rejects.toBeInstanceOf(VerificationInvalidError);
        expect(getAttempt().failedAttempts).toBe(i);
      }

      await expect(
        service.verifyCode(confirmCode(CODE)),
      ).rejects.toBeInstanceOf(VerificationAttemptsExceededError);
      expect(getAttempt().failedAttempts).toBe(5);
    });

    it('accepts the correct code on the 5th try after 4 wrong ones', async () => {
      const { service, getUser } = setup();

      for (let i = 0; i < 4; i += 1) {
        await expect(
          service.verifyCode(confirmCode('000000')),
        ).rejects.toThrow();
      }

      await expect(
        service.verifyCode(confirmCode(CODE)),
      ).resolves.toMatchObject({ status: 'active' });
      expect(getUser().status).toBe(USER_STATUSES.ACTIVE);
    });

    it('rejects an expired attempt with 400 without incrementing the failed counter', async () => {
      const { service, setAttempt, getAttempt } = setup();
      setAttempt(makeAttempt({ expiresAt: new Date(Date.now() - 1) }));

      await expect(
        service.verifyCode(confirmCode('000000')),
      ).rejects.toBeInstanceOf(VerificationInvalidError);
      expect(getAttempt().failedAttempts).toBe(0);
    });

    it('treats missing and already-consumed attempts like an invalid code (400)', async () => {
      const { service, setAttempt } = setup();

      setAttempt(null);
      await expect(
        service.verifyCode(confirmCode(CODE)),
      ).rejects.toBeInstanceOf(VerificationInvalidError);

      setAttempt(makeAttempt({ consumedAt: new Date() }));
      await expect(
        service.verifyCode(confirmCode(CODE)),
      ).rejects.toBeInstanceOf(VerificationInvalidError);
    });
  });

  describe('verifyLink (magic link)', () => {
    it('looks the attempt up by token HMAC and activates the user', async () => {
      const { service, manager, setAttempt } = setup();
      const token = 'A'.repeat(43);
      setAttempt(
        makeAttempt({
          method: VERIFICATION_METHODS.MAGIC_LINK,
          secretHmac: hmac(token),
          maxAttempts: 1,
        }),
      );

      await expect(
        service.verifyLink(new VerifyRegistrationLinkCommand(token)),
      ).resolves.toEqual({
        id: 'user-1',
        email: 'user@example.com',
        status: 'active',
      });
      expect(manager.findOne).toHaveBeenCalledWith(
        VerificationAttemptEntity,
        expect.objectContaining({
          where: {
            secretHmac: hmac(token),
            method: VERIFICATION_METHODS.MAGIC_LINK,
          },
        }),
      );
    });

    it('rejects an unknown token with 400', async () => {
      const { service, setAttempt } = setup();
      setAttempt(null);

      await expect(
        service.verifyLink(new VerifyRegistrationLinkCommand('B'.repeat(43))),
      ).rejects.toBeInstanceOf(VerificationInvalidError);
    });

    it('rejects an expired link with 400 and leaves the user pending', async () => {
      const { service, setAttempt, getUser } = setup();
      setAttempt(
        makeAttempt({
          method: VERIFICATION_METHODS.MAGIC_LINK,
          secretHmac: hmac(TOKEN),
          maxAttempts: 1,
          expiresAt: new Date(Date.now() - 1),
        }),
      );

      await expect(service.verifyLink(linkCommand())).rejects.toBeInstanceOf(
        VerificationInvalidError,
      );
      expect(getUser().status).toBe(USER_STATUSES.PENDING);
    });

    it('a link works only once: the second use is rejected with 400', async () => {
      const { service, setAttempt } = setup();
      setAttempt(
        makeAttempt({
          method: VERIFICATION_METHODS.MAGIC_LINK,
          secretHmac: hmac(TOKEN),
          maxAttempts: 1,
        }),
      );

      await service.verifyLink(linkCommand());

      await expect(service.verifyLink(linkCommand())).rejects.toBeInstanceOf(
        VerificationInvalidError,
      );
    });
  });

  describe('confirmation flag disabled after registration', () => {
    it('leaves the pending user pending until it is confirmed', async () => {
      const { service, getUser, dispatcher } = setup(
        VERIFICATION_METHODS.OTP,
        false,
      );

      await expect(
        service.verifyCode(confirmCode('000000')),
      ).rejects.toBeInstanceOf(VerificationInvalidError);
      expect(getUser().status).toBe(USER_STATUSES.PENDING);

      await service.resend(new ResendVerificationCommand('user@example.com'));
      expect(dispatcher.dispatch).toHaveBeenCalledTimes(1);
      expect(getUser().status).toBe(USER_STATUSES.PENDING);

      await expect(
        service.verifyCode(confirmCode('654321')),
      ).resolves.toMatchObject({ status: 'active' });
      expect(getUser().status).toBe(USER_STATUSES.ACTIVE);
    });
  });

  describe('resend', () => {
    const resend = (email = '  User@Example.com ') =>
      new ResendVerificationCommand(email);

    it('enforces the 60s cooldown with 429 and Retry-After seconds', async () => {
      const { service, setAttempt, dispatcher } = setup();
      setAttempt(makeAttempt({ lastSentAt: new Date(Date.now() - 20_000) }));

      const error = await service.resend(resend()).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(ResendCooldownError);
      expect((error as ResendCooldownError).retryAfterSeconds).toBe(40);
      expect(dispatcher.dispatch).not.toHaveBeenCalled();
    });

    it('rotates the secret, resets TTL and failed counter, and returns the 202 body', async () => {
      const { service, setAttempt, getAttempt, dispatcher } = setup();
      setAttempt(
        makeAttempt({
          failedAttempts: 5,
          expiresAt: new Date(Date.now() - 1),
        }),
      );

      const result = await service.resend(resend());

      const attempt = getAttempt();
      expect(attempt.secretHmac).toBe(hmac('654321'));
      expect(attempt.failedAttempts).toBe(0);
      expect(attempt.expiresAt.getTime()).toBeGreaterThan(Date.now() + 590_000);
      expect(dispatcher.dispatch).toHaveBeenCalledWith(
        attempt,
        'user@example.com',
        '654321',
      );
      expect(result).toEqual({
        confirmationRequired: true,
        method: VERIFICATION_METHODS.OTP,
        attemptId: 'attempt-1',
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(JSON.stringify(result)).not.toContain('654321');
    });

    it('allows an immediate resend after a failed delivery (lastSentAt cleared)', async () => {
      const { service, setAttempt, dispatcher } = setup();
      setAttempt(makeAttempt({ lastSentAt: null }));

      await service.resend(resend());

      expect(dispatcher.dispatch).toHaveBeenCalledTimes(1);
    });

    it('keeps the method the attempt was issued with, even if config changed', async () => {
      const { service, setAttempt, dispatcher } = setup(
        VERIFICATION_METHODS.MAGIC_LINK,
      );
      setAttempt(makeAttempt({ method: VERIFICATION_METHODS.OTP }));

      const result = await service.resend(resend());

      expect(dispatcher.issueSecret).toHaveBeenCalledWith(
        VERIFICATION_METHODS.OTP,
      );
      expect(result.method).toBe(VERIFICATION_METHODS.OTP);
    });

    it('magic link: issues a new token and the previous one stops working', async () => {
      const { service, setAttempt, dispatcher, getUser } = setup();
      setAttempt(
        makeAttempt({
          method: VERIFICATION_METHODS.MAGIC_LINK,
          secretHmac: hmac(TOKEN),
          maxAttempts: 1,
        }),
      );
      const newToken = 'N'.repeat(43);
      dispatcher.issueSecret.mockReturnValueOnce({
        raw: newToken,
        hmac: hmac(newToken),
      });

      const result = await service.resend(resend());

      expect(dispatcher.issueSecret).toHaveBeenCalledWith(
        VERIFICATION_METHODS.MAGIC_LINK,
      );
      expect(dispatcher.dispatch).toHaveBeenCalledWith(
        expect.anything(),
        'user@example.com',
        newToken,
      );
      expect(JSON.stringify(result)).not.toContain(newToken);

      await expect(service.verifyLink(linkCommand())).rejects.toBeInstanceOf(
        VerificationInvalidError,
      );
      expect(getUser().status).toBe(USER_STATUSES.PENDING);

      await expect(
        service.verifyLink(linkCommand(newToken)),
      ).resolves.toMatchObject({ status: 'active' });
    });

    it('sets lastSentAt to now so the next resend waits 60s', async () => {
      const { service, getAttempt } = setup();
      const before = Date.now();

      await service.resend(resend());

      expect(getAttempt().lastSentAt!.getTime()).toBeGreaterThanOrEqual(before);
      await expect(service.resend(resend())).rejects.toBeInstanceOf(
        ResendCooldownError,
      );
    });

    it('mail failure: throws 503 but keeps the rotated attempt saved', async () => {
      const { service, dispatcher, getAttempt, getUser } = setup();
      dispatcher.dispatch.mockRejectedValueOnce(new MailDeliveryFailedError());

      await expect(service.resend(resend())).rejects.toBeInstanceOf(
        MailDeliveryFailedError,
      );

      expect(getAttempt().secretHmac).toBe(hmac('654321'));
      expect(getAttempt().consumedAt).toBeNull();
      expect(getUser().status).toBe(USER_STATUSES.PENDING);
    });

    it('rejects resend with 400 when the pending user has no open attempt', async () => {
      const { service, setAttempt, dispatcher } = setup();
      setAttempt(makeAttempt({ consumedAt: new Date() }));

      await expect(service.resend(resend())).rejects.toBeInstanceOf(
        ResendNotAvailableError,
      );
      expect(dispatcher.dispatch).not.toHaveBeenCalled();
    });

    it('rejects resend for unknown or already active users with 400', async () => {
      const { service, setUser } = setup();

      setUser(null);
      await expect(service.resend(resend())).rejects.toBeInstanceOf(
        ResendNotAvailableError,
      );

      setUser(makeUser({ status: USER_STATUSES.ACTIVE }));
      await expect(service.resend(resend())).rejects.toBeInstanceOf(
        ResendNotAvailableError,
      );
    });
  });
});
