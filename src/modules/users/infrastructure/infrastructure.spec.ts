import { Logger } from '@nestjs/common';
import type { DataSource } from 'typeorm';
import { USER_STATUSES, UserEntity } from '@auth/domain/entities/user.entity';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import { StructuredUsersAuditLogger } from './audit/structured-users-audit.logger';
import { TypeormUserProfileReader } from './persistence/typeorm-user-profile.reader';
import { InMemoryUserReadLimiter } from './rate-limit/in-memory-user-read.limiter';

describe('InMemoryUserReadLimiter', () => {
  it('keeps separate self and foreign budgets per actor', () => {
    const limiter = new InMemoryUserReadLimiter();
    const now = new Date('2026-01-01T00:00:00.000Z');
    for (let i = 0; i < 60; i += 1) {
      expect(limiter.consume('a', 'foreign', now)).toEqual({ allowed: true });
    }
    expect(limiter.consume('a', 'foreign', now)).toEqual({
      allowed: false,
      retryAfterSeconds: 60,
    });
    expect(limiter.consume('b', 'foreign', now)).toEqual({ allowed: true });
    for (let i = 0; i < 120; i += 1) {
      expect(limiter.consume('a', 'self', now).allowed).toBe(true);
    }
    expect(limiter.consume('a', 'self', now).allowed).toBe(false);
  });

  it('frees budget once the window slides', () => {
    const limiter = new InMemoryUserReadLimiter();
    const start = new Date('2026-01-01T00:00:00.000Z');
    for (let i = 0; i < 60; i += 1) {
      limiter.consume('a', 'foreign', start);
    }
    const later = new Date(start.getTime() + 45_000);
    expect(limiter.consume('a', 'foreign', later)).toEqual({
      allowed: false,
      retryAfterSeconds: 15,
    });
    const after = new Date(start.getTime() + 60_001);
    expect(limiter.consume('a', 'foreign', after)).toEqual({ allowed: true });
  });

  it('expires hits exactly at the 60s window and reports Retry-After', () => {
    const limiter = new InMemoryUserReadLimiter();
    const start = new Date('2026-01-01T00:00:00.000Z');
    for (let i = 0; i < 120; i += 1) {
      limiter.consume('a', 'self', new Date(start.getTime() + i * 100));
    }
    expect(
      limiter.consume('a', 'self', new Date(start.getTime() + 30_000)),
    ).toEqual({ allowed: false, retryAfterSeconds: 30 });
    expect(
      limiter.consume('a', 'self', new Date(start.getTime() + 59_999)),
    ).toEqual({ allowed: false, retryAfterSeconds: 1 });
    expect(
      limiter.consume('a', 'self', new Date(start.getTime() + 60_000)),
    ).toEqual({ allowed: true });
  });

  it('sweeps idle keys at most once per window', () => {
    const limiter = new InMemoryUserReadLimiter();
    const start = new Date('2026-01-01T00:01:00.000Z');
    for (let i = 0; i < 500; i += 1) {
      limiter.consume(`user-${i}`, 'self', start);
    }
    expect(limiter.trackedKeys).toBe(500);
    const midWindow = new Date(start.getTime() + 30_000);
    limiter.consume('fresh', 'self', midWindow);
    expect(limiter.trackedKeys).toBe(501);
    const afterWindow = new Date(start.getTime() + 60_001);
    limiter.consume('fresh', 'self', afterWindow);
    expect(limiter.trackedKeys).toBe(1);
    limiter.consume('other', 'foreign', afterWindow);
    expect(limiter.trackedKeys).toBe(2);
  });
});

describe('StructuredUsersAuditLogger', () => {
  let lines: string[];

  beforeEach(() => {
    lines = [];
    jest
      .spyOn(Logger.prototype, 'log')
      .mockImplementation((message: unknown) => {
        lines.push(String(message));
      });
  });

  afterEach(() => jest.restoreAllMocks());

  it('logs only allow-listed fields', () => {
    const logger = new StructuredUsersAuditLogger();
    logger.record('users.read.allowed', {
      requestId: 'r1',
      actorUserId: 'a',
      targetUserId: 't',
      scope: 'foreign',
      outcome: 'allowed',
      durationMs: 12.6,
      ...({
        email: 'x@example.com',
        photoKey: 'photos/k',
        photoUrl: 'https://api/users/t/photo',
      } as object),
    });
    expect(JSON.parse(lines[0])).toEqual({
      event: 'users.read.allowed',
      requestId: 'r1',
      actorUserId: 'a',
      targetUserId: 't',
      scope: 'foreign',
      outcome: 'allowed',
      durationMs: 13,
    });
  });

  it('redacts token-like values and drops non-finite durations', () => {
    const logger = new StructuredUsersAuditLogger();
    logger.record('users.read.not_found', {
      targetUserId: 'aaaaaaaaaa.bbbbbbbbbb.cccccccccc',
      durationMs: Number.NaN,
    });
    expect(JSON.parse(lines[0])).toEqual({
      event: 'users.read.not_found',
      targetUserId: '[redacted]',
    });
  });

  it('never throws when the logger fails', () => {
    jest.spyOn(Logger.prototype, 'log').mockImplementation(() => {
      throw new Error('sink down');
    });
    expect(() =>
      new StructuredUsersAuditLogger().record('users.read.allowed'),
    ).not.toThrow();
  });
});

describe('TypeormUserProfileReader', () => {
  const id = '6f1c2b8e-1d2a-4c3b-9a8f-0123456789ab';
  let db: InMemoryDataSource;
  let reader: TypeormUserProfileReader;

  beforeEach(() => {
    db = new InMemoryDataSource();
    db.seed(UserEntity, [
      Object.assign(new UserEntity(), {
        id,
        email: 'a@example.com',
        passwordHash: 'hash',
        status: USER_STATUSES.ACTIVE,
        displayName: 'Ann',
        photoKey: 'photos/a',
        createdAt: new Date(0),
      }),
    ]);
    reader = new TypeormUserProfileReader(db as unknown as DataSource);
  });

  it('selects only the profile columns', async () => {
    const spy = jest.spyOn(db, 'getRepository');
    const profile = await reader.findProfile(id);
    expect(profile).toEqual({
      id,
      email: 'a@example.com',
      displayName: 'Ann',
      photoKey: 'photos/a',
      status: 'active',
      createdAt: new Date(0),
      updatedAt: new Date(0),
    });
    expect(profile).not.toHaveProperty('passwordHash');
    expect(spy).toHaveBeenCalledWith(UserEntity);
  });

  it('selects only id, status and photo key for photos', async () => {
    await expect(reader.findPhotoRef(id)).resolves.toEqual({
      id,
      status: 'active',
      photoKey: 'photos/a',
    });
  });

  it('never queries for ids that cannot be canonical UUIDs', async () => {
    const spy = jest.spyOn(db, 'getRepository');
    await expect(reader.findProfile(id.toUpperCase())).resolves.toBeNull();
    await expect(reader.findPhotoRef('user_1')).resolves.toBeNull();
    expect(spy).not.toHaveBeenCalled();
  });

  it('returns null for missing rows', async () => {
    const other = '00000000-0000-4000-8000-000000000000';
    await expect(reader.findProfile(other)).resolves.toBeNull();
    await expect(reader.findPhotoRef(other)).resolves.toBeNull();
  });

  it('normalizes absent optional columns to null', async () => {
    db.clear(UserEntity);
    db.seed(UserEntity, [
      Object.assign(new UserEntity(), {
        id,
        email: 'a@example.com',
        status: USER_STATUSES.PENDING,
        createdAt: new Date(0),
      }),
    ]);
    await expect(reader.findProfile(id)).resolves.toMatchObject({
      displayName: null,
      photoKey: null,
    });
    await expect(reader.findPhotoRef(id)).resolves.toMatchObject({
      photoKey: null,
    });
  });
});
