import type { DataSource } from 'typeorm';
import {
  makeConfig,
  type TestConfigOverrides,
} from '@auth/testing/auth-config.fixture';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import { ConfirmLoginCommand } from '@auth/application/commands/confirm-login.command';
import { ResendLoginChallengeCommand } from '@auth/application/commands/resend-login-challenge.command';
import type { AuthTokenPort } from '@auth/application/ports/auth-token.port';
import type { LoginMailSenderPort } from '@auth/application/ports/login-mail-sender.port';
import { LoginChallengeEntity } from '@auth/domain/entities/login-challenge.entity';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import type { VerificationMethod } from '@auth/domain/entities/verification-attempt.entity';
import {
  InvalidCredentialsError,
  LoginChallengeAttemptsExhaustedError,
  LoginChallengeCooldownError,
  LoginChallengeDeliveryFailedError,
  LoginChallengeInvalidError,
  LoginChallengeLockedError,
  ServiceUnavailableError,
} from '@auth/domain/errors/auth.errors';
import { LoginChallengePolicy } from '@auth/domain/policies/login-challenge.policy';
import { JwtTokenService } from '@auth/infrastructure/crypto/jwt-token.service';
import { LoginChallengeSecretService } from '@auth/infrastructure/crypto/login-challenge-secret.service';
import { LoginChallengeService } from './login-challenge.service';

const USER_ID = '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b';
const T0 = new Date('2026-12-11T12:00:00Z');

class FakeMail implements LoginMailSenderPort {
  readonly codes: string[] = [];
  readonly tokens: string[] = [];
  failing = false;
  onSend: () => void = () => undefined;

  sendLoginCode({ code }: { code: string }): Promise<void> {
    return this.deliver(() => this.codes.push(code));
  }

  sendLoginLink({ token }: { token: string }): Promise<void> {
    return this.deliver(() => this.tokens.push(token));
  }

  private deliver(record: () => void): Promise<void> {
    this.onSend();
    if (this.failing) {
      return Promise.reject(new Error('SMTP connection refused'));
    }
    record();
    return Promise.resolve();
  }
}

function makeUser(status: UserStatus = USER_STATUSES.ACTIVE): UserEntity {
  return Object.assign(new UserEntity(), {
    id: USER_ID,
    email: 'user@example.com',
    passwordHash: '$argon2id$hash',
    status,
    createdAt: T0,
  });
}

function setup(configOverrides: TestConfigOverrides = {}) {
  const config = makeConfig(configOverrides);
  const db = new InMemoryDataSource();
  db.seed(UserEntity, [makeUser()]);
  const mail = new FakeMail();
  const tokens = new JwtTokenService(config);
  const audit = { record: jest.fn() };
  const service = new LoginChallengeService(
    db as unknown as DataSource,
    new LoginChallengePolicy(config),
    new LoginChallengeSecretService(config),
    mail,
    tokens,
    audit,
  );

  const challenges = () => db.all(LoginChallengeEntity);
  const challenge = (id: string) => challenges().find((c) => c.id === id)!;
  const setStatus = (status: UserStatus) => {
    const users = db.all(UserEntity);
    users[0].status = status;
    void db.manager.save(UserEntity, users[0]);
  };
  return { db, mail, tokens, audit, service, challenges, challenge, setStatus };
}

function advance(seconds: number): void {
  jest.setSystemTime(new Date(Date.now() + seconds * 1000));
}

function wrongCode(code: string): string {
  return code === '000000' ? '111111' : '000000';
}

describe('LoginChallengeService', () => {
  beforeEach(() => {
    jest.useFakeTimers({ now: T0, doNotFake: ['nextTick', 'setImmediate'] });
  });
  afterEach(() => jest.useRealTimers());

  async function issue(
    ctx: ReturnType<typeof setup>,
    method: VerificationMethod = 'otp',
  ) {
    return ctx.service.issue(USER_ID, method, { ip: '203.0.113.5' });
  }

  describe('issue', () => {
    it('returns a 202 descriptor without any secret', async () => {
      const ctx = setup();
      const result = await issue(ctx);

      expect(result.attemptId).toMatch(/^[0-9a-f-]{36}$/);
      expect(result).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId: result.attemptId,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(JSON.stringify(result)).not.toContain(ctx.mail.codes[0]);
    });

    it('stores only a keyed hash of the 6-digit code', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const [code] = ctx.mail.codes;
      const row = ctx.challenge(attemptId);

      expect(code).toMatch(/^\d{6}$/);
      expect(row.secretHash).toMatch(/^[0-9a-f]{64}$/);
      expect(JSON.stringify(row)).not.toContain(code);
      expect(row).toMatchObject({ attempts: 0, consumedAt: null });
    });

    it('commits the attempt before calling SMTP', async () => {
      const ctx = setup();
      let rowsAtSend = 0;
      ctx.mail.onSend = () => {
        rowsAtSend = ctx.challenges().length;
      };

      await issue(ctx);

      expect(rowsAtSend).toBe(1);
    });

    it('locks the user before the prior attempt', async () => {
      const ctx = setup();
      const first = await issue(ctx);
      advance(60);
      ctx.db.lockLog.length = 0;

      await issue(ctx);

      expect(ctx.db.lockLog).toEqual([
        `users:${USER_ID}`,
        `login_challenges:${first.attemptId}`,
      ]);
    });

    it('enforces the 60s cooldown from last_sent_at with the remaining seconds', async () => {
      const ctx = setup();
      await issue(ctx);
      advance(45);

      const attempt = issue(ctx);
      await expect(attempt).rejects.toThrow(LoginChallengeCooldownError);
      await expect(issue(ctx)).rejects.toMatchObject({
        publicDetails: { retryAfterSeconds: 15 },
      });
      expect(ctx.challenges()).toHaveLength(1);
    });

    it('consumes the prior attempt as replaced after the cooldown', async () => {
      const ctx = setup();
      const first = await issue(ctx);
      advance(60);

      const second = await issue(ctx);

      expect(ctx.challenge(first.attemptId)).toMatchObject({
        consumedReason: 'replaced',
      });
      expect(ctx.challenge(second.attemptId).consumedAt).toBeNull();
    });

    it('re-checks the user is active under lock', async () => {
      const ctx = setup();
      ctx.setStatus(USER_STATUSES.BLOCKED);

      await expect(issue(ctx)).rejects.toThrow(InvalidCredentialsError);
      expect(ctx.challenges()).toHaveLength(0);
    });

    it('returns 503 details without the secret when SMTP fails after commit', async () => {
      const ctx = setup();
      ctx.mail.failing = true;

      const error = await issue(ctx).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(LoginChallengeDeliveryFailedError);
      const { attemptId } = (error as LoginChallengeDeliveryFailedError)
        .publicDetails as { attemptId: string };
      expect(
        (error as LoginChallengeDeliveryFailedError).publicDetails,
      ).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId,
        retryAfterSeconds: 60,
      });
      expect(ctx.challenge(attemptId).consumedAt).toBeNull();
      expect(ctx.audit.record).toHaveBeenCalledWith(
        'auth.dependency.unavailable',
        expect.objectContaining({ dependency: 'smtp', attemptId }),
      );
    });

    it('delivers magic links as attemptId.secret with 32 random bytes', async () => {
      const ctx = setup();
      const { attemptId, method } = await issue(ctx, 'magic_link');
      const [token] = ctx.mail.tokens;
      const [id, secret] = token.split('.');

      expect(method).toBe('magic_link');
      expect(id).toBe(attemptId);
      expect(Buffer.from(secret, 'base64url')).toHaveLength(32);
      expect(JSON.stringify(ctx.challenge(attemptId))).not.toContain(secret);
    });
  });

  describe('confirm (otp)', () => {
    it('issues tokens, consumes the attempt and locks user then attempt', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      ctx.db.lockLog.length = 0;

      const tokens = await ctx.service.confirm(
        ConfirmLoginCommand.withCode(attemptId, ctx.mail.codes[0]),
      );

      expect(ctx.tokens.verify(tokens.accessToken, 'access')).toEqual({
        ok: true,
        userId: USER_ID,
      });
      expect(ctx.db.lockLog).toEqual([
        `users:${USER_ID}`,
        `login_challenges:${attemptId}`,
      ]);
      expect(ctx.challenge(attemptId).consumedReason).toBe('confirmed');
    });

    it('rejects 4 wrong codes with 400, the 5th with attempts_exhausted, then 429', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const bad = ConfirmLoginCommand.withCode(
        attemptId,
        wrongCode(ctx.mail.codes[0]),
      );

      for (let i = 1; i <= 4; i += 1) {
        await expect(ctx.service.confirm(bad)).rejects.toThrow(
          LoginChallengeInvalidError,
        );
        expect(ctx.challenge(attemptId).attempts).toBe(i);
      }
      await expect(ctx.service.confirm(bad)).rejects.toThrow(
        LoginChallengeAttemptsExhaustedError,
      );
      expect(ctx.challenge(attemptId)).toMatchObject({
        attempts: 5,
        consumedReason: 'attempts_exhausted',
      });

      const correct = ConfirmLoginCommand.withCode(
        attemptId,
        ctx.mail.codes[0],
      );
      await expect(ctx.service.confirm(correct)).rejects.toThrow(
        LoginChallengeLockedError,
      );
    });

    it('still accepts the correct code on the 5th try', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const code = ctx.mail.codes[0];
      for (let i = 0; i < 4; i += 1) {
        await ctx.service
          .confirm(ConfirmLoginCommand.withCode(attemptId, wrongCode(code)))
          .catch(() => undefined);
      }

      await expect(
        ctx.service.confirm(ConfirmLoginCommand.withCode(attemptId, code)),
      ).resolves.toHaveProperty('accessToken');
    });

    it('rejects an expired attempt with 400 without incrementing attempts', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      advance(600);

      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withCode(attemptId, ctx.mail.codes[0]),
        ),
      ).rejects.toThrow(LoginChallengeInvalidError);
      expect(ctx.challenge(attemptId).attempts).toBe(0);
      expect(ctx.audit.record).toHaveBeenCalledWith(
        'auth.challenge.expired',
        expect.objectContaining({ attemptId, reason: 'expired' }),
      );
    });

    it('accepts the code just before the 10-minute TTL', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      advance(599);

      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withCode(attemptId, ctx.mail.codes[0]),
        ),
      ).resolves.toHaveProperty('refreshToken');
    });

    it.each([['unknown attempt', 'a1b2c3d4-0000-4000-8000-000000000000']])(
      'rejects an %s with 400',
      async (_label, attemptId) => {
        const ctx = setup();
        await expect(
          ctx.service.confirm(
            ConfirmLoginCommand.withCode(attemptId, '123456'),
          ),
        ).rejects.toThrow(LoginChallengeInvalidError);
      },
    );

    it('rejects reuse of an already confirmed attempt with 400', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const command = ConfirmLoginCommand.withCode(
        attemptId,
        ctx.mail.codes[0],
      );
      await ctx.service.confirm(command);

      await expect(ctx.service.confirm(command)).rejects.toThrow(
        LoginChallengeInvalidError,
      );
    });

    it.each([
      USER_STATUSES.PENDING,
      USER_STATUSES.BLOCKED,
      USER_STATUSES.DELETING,
      USER_STATUSES.DELETED,
    ])(
      'returns invalid_credentials for a %s user and consumes the attempt as user_inactive',
      async (status) => {
        const ctx = setup();
        const { attemptId } = await issue(ctx);
        ctx.setStatus(status);
        const command = ConfirmLoginCommand.withCode(
          attemptId,
          ctx.mail.codes[0],
        );

        await expect(ctx.service.confirm(command)).rejects.toThrow(
          InvalidCredentialsError,
        );
        expect(ctx.challenge(attemptId).consumedReason).toBe('user_inactive');
        await expect(ctx.service.confirm(command)).rejects.toThrow(
          LoginChallengeInvalidError,
        );
      },
    );

    it('rejects a magic-link token against an OTP attempt without counting it', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);

      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withMagicLinkToken(
            `${attemptId}.${'A'.repeat(43)}`,
          ),
        ),
      ).rejects.toThrow(LoginChallengeInvalidError);
      expect(ctx.challenge(attemptId).attempts).toBe(0);
    });

    it('returns 503 and rolls back when token signing fails, so the code can be retried', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const command = ConfirmLoginCommand.withCode(
        attemptId,
        ctx.mail.codes[0],
      );
      const issuePair = jest
        .spyOn(ctx.tokens as AuthTokenPort, 'issuePair')
        .mockImplementationOnce(() => {
          throw new ServiceUnavailableError('token_signing');
        });

      await expect(ctx.service.confirm(command)).rejects.toThrow(
        ServiceUnavailableError,
      );
      expect(ctx.challenge(attemptId).consumedAt).toBeNull();

      issuePair.mockRestore();
      await expect(ctx.service.confirm(command)).resolves.toHaveProperty(
        'accessToken',
      );
    });

    it('maps a database outage to 503', async () => {
      const ctx = setup();
      ctx.db.failNext(
        Object.assign(new Error('down'), { code: 'ECONNREFUSED' }),
      );

      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withCode(
            'a1b2c3d4-0000-4000-8000-000000000000',
            '123456',
          ),
        ),
      ).rejects.toThrow(ServiceUnavailableError);
    });
  });

  describe('confirm (magic_link)', () => {
    it('logs in with a valid attemptId.secret token', async () => {
      const ctx = setup();
      await issue(ctx, 'magic_link');

      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withMagicLinkToken(ctx.mail.tokens[0]),
        ),
      ).resolves.toHaveProperty('accessToken');
    });

    it('rejects a wrong secret with 400 and never counts attempts', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx, 'magic_link');
      const forged = ConfirmLoginCommand.withMagicLinkToken(
        `${attemptId}.${'B'.repeat(43)}`,
      );

      for (let i = 0; i < 6; i += 1) {
        await expect(ctx.service.confirm(forged)).rejects.toThrow(
          LoginChallengeInvalidError,
        );
      }
      expect(ctx.challenge(attemptId)).toMatchObject({
        attempts: 0,
        consumedAt: null,
      });
      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withMagicLinkToken(ctx.mail.tokens[0]),
        ),
      ).resolves.toHaveProperty('accessToken');
    });
  });

  describe('resend', () => {
    it('rejects a resend inside 60s with 429 and the remaining seconds', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      advance(20);

      await expect(
        ctx.service.resend(new ResendLoginChallengeCommand(attemptId)),
      ).rejects.toMatchObject({
        code: 'resend_cooldown',
        publicDetails: { retryAfterSeconds: 40 },
      });
    });

    it('rotates secret and hash, resets attempts, updates last_sent_at and invalidates the old code', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const oldCode = ctx.mail.codes[0];
      const oldHash = ctx.challenge(attemptId).secretHash;
      await ctx.service
        .confirm(ConfirmLoginCommand.withCode(attemptId, wrongCode(oldCode)))
        .catch(() => undefined);
      advance(60);

      const result = await ctx.service.resend(
        new ResendLoginChallengeCommand(attemptId),
      );

      const row = ctx.challenge(attemptId);
      expect(result.attemptId).toBe(attemptId);
      expect(row.attempts).toBe(0);
      expect(row.secretHash).not.toBe(oldHash);
      expect(row.lastSentAt).toEqual(new Date(Date.now()));
      const newCode = ctx.mail.codes[1];
      if (newCode !== oldCode) {
        await expect(
          ctx.service.confirm(ConfirmLoginCommand.withCode(attemptId, oldCode)),
        ).rejects.toThrow(LoginChallengeInvalidError);
      }
      await expect(
        ctx.service.confirm(ConfirmLoginCommand.withCode(attemptId, newCode)),
      ).resolves.toHaveProperty('accessToken');
    });

    it('keeps the original method even if the configured method changed', async () => {
      const ctx = setup({ LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp' });
      const { attemptId } = await issue(ctx, 'magic_link');
      advance(60);

      const result = await ctx.service.resend(
        new ResendLoginChallengeCommand(attemptId),
      );

      expect(result.method).toBe('magic_link');
      expect(ctx.mail.tokens).toHaveLength(2);
    });

    it('works after the 10-minute TTL and restarts the window', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      advance(3600);

      await ctx.service.resend(new ResendLoginChallengeCommand(attemptId));
      advance(599);

      await expect(
        ctx.service.confirm(
          ConfirmLoginCommand.withCode(attemptId, ctx.mail.codes[1]),
        ),
      ).resolves.toHaveProperty('accessToken');
    });

    it('locks user then attempt', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      advance(60);
      ctx.db.lockLog.length = 0;

      await ctx.service.resend(new ResendLoginChallengeCommand(attemptId));

      expect(ctx.db.lockLog).toEqual([
        `users:${USER_ID}`,
        `login_challenges:${attemptId}`,
      ]);
    });

    it('returns 429 for an exhausted attempt', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      const bad = ConfirmLoginCommand.withCode(
        attemptId,
        wrongCode(ctx.mail.codes[0]),
      );
      for (let i = 0; i < 5; i += 1) {
        await ctx.service.confirm(bad).catch(() => undefined);
      }
      advance(60);

      await expect(
        ctx.service.resend(new ResendLoginChallengeCommand(attemptId)),
      ).rejects.toThrow(LoginChallengeLockedError);
    });

    it('returns 400 for a replaced attempt', async () => {
      const ctx = setup();
      const first = await issue(ctx);
      advance(60);
      await issue(ctx);
      advance(60);

      await expect(
        ctx.service.resend(new ResendLoginChallengeCommand(first.attemptId)),
      ).rejects.toThrow(LoginChallengeInvalidError);
    });

    it('returns 400 and consumes as user_inactive when the user was blocked', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      ctx.setStatus(USER_STATUSES.BLOCKED);
      advance(60);

      await expect(
        ctx.service.resend(new ResendLoginChallengeCommand(attemptId)),
      ).rejects.toThrow(LoginChallengeInvalidError);
      expect(ctx.challenge(attemptId).consumedReason).toBe('user_inactive');
    });

    it('returns 503 with retry details when SMTP fails, keeping the rotation', async () => {
      const ctx = setup();
      const { attemptId } = await issue(ctx);
      advance(60);
      ctx.mail.failing = true;

      await expect(
        ctx.service.resend(new ResendLoginChallengeCommand(attemptId)),
      ).rejects.toMatchObject({
        code: 'mail_delivery_failed',
        publicDetails: {
          confirmationRequired: true,
          method: 'otp',
          attemptId,
          retryAfterSeconds: 60,
        },
      });
    });
  });
});
