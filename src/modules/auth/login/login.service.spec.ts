import {
  makeConfig,
  type TestConfigOverrides,
} from '@auth/testing/auth-config.fixture';
import { USER_STATUSES, type UserStatus } from '@/modules/users';
import { UserEntity } from '@/modules/users/user.entity';
import {
  InvalidCredentialsError,
  RateLimitedError,
  ServiceUnavailableError,
} from '@auth/shared/auth.errors';
import { LoginFailureLimiter } from './login-failure.limiter';
import { LoginChallengePolicy } from './login-challenge.policy';
import type { LoginChallengeService } from './login-challenge.service';
import { LoginService } from './login.service';
import type { UserLookupService } from '@auth/shared/user-lookup.service';
import { type JwtTokenService } from '@auth/session/jwt-token.service';
import { type PasswordHasher } from '@auth/shared/password-hasher';
import type { AuthAuditLogger } from '@auth/shared/auth-audit.logger';

const USER_ID = '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b';
const PASSWORD = '  Secret pass 1  ';

function makeUser(status: UserStatus = USER_STATUSES.ACTIVE): UserEntity {
  return Object.assign(new UserEntity(), {
    id: USER_ID,
    email: 'user@example.com',
    passwordHash: `hash(${PASSWORD})`,
    status,
  });
}

function setup(user: UserEntity | null, overrides: TestConfigOverrides = {}) {
  const users = { findCredentialsByEmail: jest.fn().mockResolvedValue(user) };
  const hash = jest.fn((password: string) =>
    Promise.resolve(`hash(${password})`),
  );
  const verify = jest.fn((stored: string, password: string) =>
    Promise.resolve(stored === `hash(${password})`),
  );
  const hasher: PasswordHasher = { hash, verify };
  const tokens = {
    issuePair: jest.fn(() => ({ accessToken: 'a', refreshToken: 'r' })),
    verify: jest.fn(),
  };
  const challenges = {
    issue: jest.fn().mockResolvedValue({
      confirmationRequired: true,
      method: 'otp',
      attemptId: 'attempt-1',
      expiresInSeconds: 600,
      resendAfterSeconds: 60,
    }),
  };
  const audit = { record: jest.fn() };
  const limiter = new LoginFailureLimiter();
  const service = new LoginService(
    users as unknown as UserLookupService,
    new LoginChallengePolicy(makeConfig(overrides)),
    challenges as unknown as LoginChallengeService,
    hasher,
    tokens as unknown as JwtTokenService,
    audit as unknown as AuthAuditLogger,
    limiter,
  );
  return { service, users, hash, verify, tokens, challenges, audit, limiter };
}

describe('LoginService rate limiting per (email, IP)', () => {
  async function failTimes(
    ctx: ReturnType<typeof setup>,
    times: number,
    email = 'user@example.com',
    ip = '203.0.113.1',
  ) {
    for (let i = 0; i < times; i += 1) {
      await ctx.service
        .login({ email: email, password: 'wrong pass 1', ip: ip })
        .catch(() => undefined);
    }
  }

  it('blocks the 6th check after 5 failures with 429 rate_limited, even with the right password', async () => {
    const ctx = setup(makeUser());
    await failTimes(ctx, 5);
    ctx.verify.mockClear();

    const error = await ctx.service
      .login({
        email: 'user@example.com',
        password: PASSWORD,
        ip: '203.0.113.1',
      })
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(RateLimitedError);
    expect((error as RateLimitedError).publicDetails).toEqual({
      retryAfterSeconds: expect.any(Number) as number,
    });
    expect(ctx.verify).not.toHaveBeenCalled();
    expect(ctx.audit.record).toHaveBeenCalledWith(
      'auth.rate_limited',
      expect.objectContaining({
        reason: 'login_failed_checks',
        email: 'user@example.com',
      }),
    );
  });

  it('still allows the 5th check', async () => {
    const ctx = setup(makeUser());
    await failTimes(ctx, 4);

    await expect(
      ctx.service.login({
        email: 'user@example.com',
        password: PASSWORD,
        ip: '203.0.113.1',
      }),
    ).resolves.toHaveProperty('kind', 'session');
  });

  it('counts unknown emails too, keyed by normalized email', async () => {
    const ctx = setup(null);
    await failTimes(ctx, 5, 'Ghost@Example.com ');

    await expect(
      ctx.service.login({
        email: 'ghost@example.com',
        password: PASSWORD,
        ip: '203.0.113.1',
      }),
    ).rejects.toThrow(RateLimitedError);
  });

  it('keeps separate budgets for another IP or another email', async () => {
    const ctx = setup(makeUser());
    await failTimes(ctx, 5);

    await expect(
      ctx.service.login({
        email: 'user@example.com',
        password: PASSWORD,
        ip: '198.51.100.9',
      }),
    ).resolves.toHaveProperty('kind', 'session');
    await expect(
      ctx.service.login({
        email: 'other@example.com',
        password: 'x',
        ip: '203.0.113.1',
      }),
    ).rejects.toThrow(InvalidCredentialsError);
  });
});

describe('LoginService', () => {
  it('trims and lowercases the email before lookup', async () => {
    const ctx = setup(makeUser());
    await ctx.service.login({
      email: '  User@Example.COM ',
      password: PASSWORD,
    });
    expect(ctx.users.findCredentialsByEmail).toHaveBeenCalledWith(
      'user@example.com',
    );
  });

  it('preserves leading, trailing and inner password spaces', async () => {
    const ctx = setup(makeUser());

    await expect(
      ctx.service.login({ email: 'user@example.com', password: PASSWORD }),
    ).resolves.toEqual({
      kind: 'session',
      tokens: { accessToken: 'a', refreshToken: 'r' },
    });
    expect(ctx.verify).toHaveBeenCalledWith(`hash(${PASSWORD})`, PASSWORD);
    await expect(
      ctx.service.login({
        email: 'user@example.com',
        password: PASSWORD.trim(),
      }),
    ).rejects.toThrow(InvalidCredentialsError);
  });

  it('logs in directly (session) when email confirmation is disabled', async () => {
    const ctx = setup(makeUser(), { LOGIN_EMAIL_CONFIRMATION_ENABLED: false });

    const result = await ctx.service.login({
      email: 'user@example.com',
      password: PASSWORD,
      ip: '203.0.113.1',
    });

    expect(result.kind).toBe('session');
    expect(ctx.tokens.issuePair).toHaveBeenCalledWith(USER_ID);
    expect(ctx.challenges.issue).not.toHaveBeenCalled();
    expect(ctx.audit.record).toHaveBeenCalledWith('auth.login.succeeded', {
      userId: USER_ID,
      ip: '203.0.113.1',
    });
  });

  it.each(['otp', 'magic_link'])(
    'starts a %s challenge (no tokens) when confirmation is enabled',
    async (method) => {
      const ctx = setup(makeUser(), {
        LOGIN_EMAIL_CONFIRMATION_ENABLED: true,
        LOGIN_EMAIL_CONFIRMATION_METHOD: method,
      });

      const result = await ctx.service.login({
        email: 'user@example.com',
        password: PASSWORD,
        ip: '203.0.113.1',
      });

      expect(result.kind).toBe('challenge');
      expect(ctx.tokens.issuePair).not.toHaveBeenCalled();
      expect(ctx.challenges.issue).toHaveBeenCalledWith(USER_ID, method, {
        ip: '203.0.113.1',
      });
    },
  );

  it('verifies against a dummy hash for unknown emails and aliases the email in audit', async () => {
    const ctx = setup(null);

    await expect(
      ctx.service.login({
        email: 'ghost@example.com',
        password: PASSWORD,
        ip: '203.0.113.1',
      }),
    ).rejects.toThrow(InvalidCredentialsError);

    expect(ctx.hash).toHaveBeenCalledTimes(1);
    expect(ctx.verify).toHaveBeenCalledTimes(1);
    expect(ctx.audit.record).toHaveBeenCalledWith('auth.login.failed', {
      email: 'ghost@example.com',
      reason: 'unknown_email',
      ip: '203.0.113.1',
    });
  });

  it('computes the dummy hash only once', async () => {
    const ctx = setup(null);
    for (let i = 0; i < 3; i += 1) {
      await ctx.service
        .login({ email: 'ghost@example.com', password: PASSWORD })
        .catch(() => undefined);
    }
    expect(ctx.hash).toHaveBeenCalledTimes(1);
    expect(ctx.verify).toHaveBeenCalledTimes(3);
  });

  it('rejects a wrong password with invalid_credentials', async () => {
    const ctx = setup(makeUser());
    await expect(
      ctx.service.login({
        email: 'user@example.com',
        password: 'wrong pass 1',
      }),
    ).rejects.toThrow(InvalidCredentialsError);
    expect(ctx.audit.record).toHaveBeenCalledWith(
      'auth.login.failed',
      expect.objectContaining({ userId: USER_ID, reason: 'wrong_password' }),
    );
  });

  it.each([
    USER_STATUSES.PENDING,
    USER_STATUSES.BLOCKED,
    USER_STATUSES.DELETING,
    USER_STATUSES.DELETED,
  ])(
    'rejects a %s user with the same error even with the right password',
    async (status) => {
      const ctx = setup(makeUser(status));

      const error = await ctx.service
        .login({ email: 'user@example.com', password: PASSWORD })
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(InvalidCredentialsError);
      expect(error).toEqual(new InvalidCredentialsError());
      expect(ctx.verify).toHaveBeenCalledTimes(1);
      expect(ctx.tokens.issuePair).not.toHaveBeenCalled();
    },
  );

  it('treats a hasher error as a failed check, not a 500', async () => {
    const ctx = setup(makeUser());
    ctx.verify.mockRejectedValue(new Error('bad hash'));
    await expect(
      ctx.service.login({ email: 'user@example.com', password: PASSWORD }),
    ).rejects.toThrow(InvalidCredentialsError);
  });

  it('audits and rethrows a signing outage (controller sets no cookies)', async () => {
    const ctx = setup(makeUser());
    ctx.tokens.issuePair.mockImplementation(() => {
      throw new ServiceUnavailableError('token_signing');
    });

    await expect(
      ctx.service.login({ email: 'user@example.com', password: PASSWORD }),
    ).rejects.toThrow(ServiceUnavailableError);
    expect(ctx.audit.record).toHaveBeenCalledWith(
      'auth.dependency.unavailable',
      expect.objectContaining({ dependency: 'token_signing' }),
    );
  });
});
