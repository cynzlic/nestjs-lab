import type { DataSource } from 'typeorm';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import { USER_STATUSES, type UserStatus, UsersService } from '@/modules/users';
import { UserEntity } from '@/modules/users/user.entity';
import {
  InvalidSessionError,
  ServiceUnavailableError,
} from '@auth/shared/auth.errors';
import { JwtTokenService } from './jwt-token.service';
import { SessionAccessService } from './session-access.service';
import { SessionLifecycleService } from './session-lifecycle.service';
import { UserLookupService } from '@auth/shared/user-lookup.service';
import type { AuthAuditLogger } from '@auth/shared/auth-audit.logger';

const USER_ID = '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b';
const T0 = new Date('2026-12-11T12:00:00Z');

function setup(status: UserStatus = USER_STATUSES.ACTIVE) {
  const db = new InMemoryDataSource();
  db.seed(UserEntity, [
    Object.assign(new UserEntity(), {
      id: USER_ID,
      email: 'user@example.com',
      passwordHash: '$argon2id$hash',
      status,
    }),
  ]);
  const audit = { record: jest.fn() };
  const auditLogger = audit as unknown as AuthAuditLogger;
  const tokens = new JwtTokenService(makeConfig());
  const users = new UserLookupService(
    new UsersService(db as unknown as DataSource),
    auditLogger,
  );
  const access = new SessionAccessService(users, tokens, auditLogger);
  const service = new SessionLifecycleService(access, tokens, auditLogger);
  return { db, audit, tokens, service };
}

describe('SessionLifecycleService', () => {
  beforeEach(() => {
    jest.useFakeTimers({ now: T0, doNotFake: ['nextTick', 'setImmediate'] });
  });
  afterEach(() => jest.useRealTimers());

  it('rotates: a valid refresh token yields a fresh access + refresh pair', async () => {
    const ctx = setup();
    const original = ctx.tokens.issuePair(USER_ID);
    jest.setSystemTime(new Date(T0.getTime() + 60_000));

    const rotated = await ctx.service.refresh(original.refreshToken, {
      ip: '203.0.113.4',
    });

    expect(rotated.refreshToken).not.toBe(original.refreshToken);
    expect(ctx.tokens.verify(rotated.accessToken, 'access')).toEqual({
      ok: true,
      userId: USER_ID,
    });
    expect(ctx.audit.record).toHaveBeenCalledWith('auth.refresh.succeeded', {
      userId: USER_ID,
      ip: '203.0.113.4',
    });
  });

  it('does not revoke the previous refresh token (no denylist) before its exp', async () => {
    const ctx = setup();
    const original = ctx.tokens.issuePair(USER_ID);
    jest.setSystemTime(new Date(T0.getTime() + 60_000));

    await ctx.service.refresh(original.refreshToken);

    await expect(
      ctx.service.refresh(original.refreshToken),
    ).resolves.toHaveProperty('accessToken');
  });

  it('does not write to the database', async () => {
    const ctx = setup();
    const before = ctx.db.transactionCount;
    await ctx.service.refresh(ctx.tokens.issuePair(USER_ID).refreshToken);
    expect(ctx.db.transactionCount).toBe(before);
  });

  it.each([
    ['missing', undefined],
    ['malformed', 'garbage'],
  ])(
    'rejects a %s refresh token with invalid_session',
    async (category, token) => {
      const ctx = setup();
      await expect(ctx.service.refresh(token)).rejects.toThrow(
        InvalidSessionError,
      );
      expect(ctx.audit.record).toHaveBeenCalledWith(
        'auth.refresh.failed',
        expect.objectContaining({ category }),
      );
    },
  );

  it('rejects an access token used as refresh token', async () => {
    const ctx = setup();
    await expect(
      ctx.service.refresh(ctx.tokens.issuePair(USER_ID).accessToken),
    ).rejects.toThrow(InvalidSessionError);
  });

  it('rejects an expired refresh token', async () => {
    const ctx = setup();
    const { refreshToken } = ctx.tokens.issuePair(USER_ID);
    jest.setSystemTime(new Date(T0.getTime() + (2_592_000 + 30) * 1000));

    await expect(ctx.service.refresh(refreshToken)).rejects.toThrow(
      InvalidSessionError,
    );
    expect(ctx.audit.record).toHaveBeenCalledWith(
      'auth.refresh.failed',
      expect.objectContaining({ category: 'expired' }),
    );
  });

  it.each([
    USER_STATUSES.PENDING,
    USER_STATUSES.BLOCKED,
    USER_STATUSES.DELETING,
    USER_STATUSES.DELETED,
  ])('rejects refresh for a %s user as user_inactive', async (status) => {
    const ctx = setup(status);
    await expect(
      ctx.service.refresh(ctx.tokens.issuePair(USER_ID).refreshToken),
    ).rejects.toThrow(InvalidSessionError);
    expect(ctx.audit.record).toHaveBeenCalledWith(
      'auth.refresh.failed',
      expect.objectContaining({ category: 'user_inactive', userId: USER_ID }),
    );
  });

  it('returns 503 when the database is unavailable', async () => {
    const ctx = setup();
    const { refreshToken } = ctx.tokens.issuePair(USER_ID);
    ctx.db.failNext(Object.assign(new Error('down'), { code: '57P01' }));

    await expect(ctx.service.refresh(refreshToken)).rejects.toThrow(
      ServiceUnavailableError,
    );
  });

  it('returns 503 and audits when signing fails', async () => {
    const ctx = setup();
    const { refreshToken } = ctx.tokens.issuePair(USER_ID);
    jest.spyOn(ctx.tokens, 'issuePair').mockImplementation(() => {
      throw new ServiceUnavailableError('token_signing');
    });

    await expect(ctx.service.refresh(refreshToken)).rejects.toThrow(
      ServiceUnavailableError,
    );
    expect(ctx.audit.record).toHaveBeenCalledWith(
      'auth.dependency.unavailable',
      expect.objectContaining({ dependency: 'token_signing' }),
    );
  });

  it('logout only records an audit event', () => {
    const ctx = setup();
    const before = ctx.db.transactionCount;
    ctx.service.logout({ ip: '203.0.113.4' });
    expect(ctx.audit.record).toHaveBeenCalledWith('auth.logout', {
      ip: '203.0.113.4',
    });
    expect(ctx.db.transactionCount).toBe(before);
  });
});
