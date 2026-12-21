import type { RbacDecisionService } from '@/modules/rbac/application/services/rbac-decision.service';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  AuthorizationUnavailableError,
  PermissionDeniedError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type { UserReadLimiterPort } from '@/modules/users/application/ports/user-read-limiter.port';
import type { UsersAuditPort } from '@/modules/users/application/ports/users-audit.port';
import {
  InvalidUserIdError,
  UsersRateLimitedError,
} from '@/modules/users/domain/errors/users.errors';
import {
  UserReadAccessService,
  elapsedSince,
  type UserReadContext,
} from './user-read-access.service';

const context: UserReadContext = {
  requestId: 'req-1',
  actorUserId: 'actor',
  operation: 'users.profile.read',
  route: 'GET /users/:userId',
  startedAt: Date.now(),
};

describe('UserReadAccessService', () => {
  const decide = jest.fn();
  const consume = jest.fn();
  const record = jest.fn();
  let service: UserReadAccessService;

  beforeEach(() => {
    decide.mockReset().mockResolvedValue({ allowed: true, policyVersion: '1' });
    consume.mockReset().mockReturnValue({ allowed: true });
    record.mockReset();
    service = new UserReadAccessService(
      { decide } as unknown as RbacDecisionService,
      { consume } as UserReadLimiterPort,
      { record } as UsersAuditPort,
    );
  });

  it('authorizes self reads without consulting read_any', async () => {
    await expect(service.authorize(context, 'actor')).resolves.toMatchObject({
      scope: 'self',
      targetUserId: 'actor',
    });
    expect(decide).not.toHaveBeenCalled();
    expect(consume).toHaveBeenCalledWith('actor', 'self');
  });

  it('requires users@read_any for foreign reads', async () => {
    await service.authorize(context, 'other');
    expect(decide).toHaveBeenCalledWith({
      userId: 'actor',
      permission: 'users',
      action: 'read_any',
    });
    expect(consume).toHaveBeenCalledWith('actor', 'foreign');
  });

  it('denies foreign reads without read_any before rate limiting', async () => {
    decide.mockResolvedValue({ allowed: false, policyVersion: '1' });
    await expect(service.authorize(context, 'other')).rejects.toBeInstanceOf(
      PermissionDeniedError,
    );
    expect(consume).not.toHaveBeenCalled();
    expect(record).toHaveBeenCalledWith(
      'users.permission.denied',
      expect.not.objectContaining({
        targetUserId: expect.anything() as unknown,
      }),
    );
  });

  it('fails closed with 503 when RBAC is unavailable', async () => {
    decide.mockRejectedValue(new RbacPolicyUnavailableError('down'));
    await expect(service.authorize(context, 'other')).rejects.toBeInstanceOf(
      AuthorizationUnavailableError,
    );
    expect(record).toHaveBeenCalledWith(
      'users.dependency.unavailable',
      expect.objectContaining({ dependency: 'rbac_policy' }),
    );
  });

  it('rejects with 429 when the budget is exhausted', async () => {
    consume.mockReturnValue({ allowed: false, retryAfterSeconds: 12 });
    const error = await service
      .authorize(context, 'actor')
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(UsersRateLimitedError);
    expect((error as UsersRateLimitedError).retryAfterSeconds).toBe(12);
    expect(record).toHaveBeenCalledWith(
      'users.read.rate_limited',
      expect.objectContaining({ targetUserId: 'actor', scope: 'self' }),
    );
  });

  it('rejects malformed ids defensively', async () => {
    await expect(service.authorize(context, 'a.b')).rejects.toBeInstanceOf(
      InvalidUserIdError,
    );
  });

  it('never reports negative durations', () => {
    expect(elapsedSince(100, 50)).toBe(0);
    expect(elapsedSince(100, 150)).toBe(50);
  });
});
