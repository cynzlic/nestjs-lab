import type { AuthTokenPort } from '@auth/application/ports/auth-token.port';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import {
  InvalidSessionError,
  ServiceUnavailableError,
  UNAVAILABLE_DEPENDENCIES,
} from '@auth/domain/errors/auth.errors';
import { SessionAccessService } from './session-access.service';
import type { UserLookupService } from './user-lookup.service';

const USER_ID = '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b';

function setup(user: UserEntity | null) {
  const tokens = {
    issuePair: jest.fn(),
    verify: jest.fn().mockReturnValue({ ok: true, userId: USER_ID }),
  };
  const users = { findStatusById: jest.fn().mockResolvedValue(user) };
  const audit = { record: jest.fn() };
  const service = new SessionAccessService(
    users as unknown as UserLookupService,
    tokens as unknown as AuthTokenPort,
    audit,
  );
  return { service, tokens, users, audit };
}

function user(status: UserStatus): UserEntity {
  return Object.assign(new UserEntity(), {
    id: USER_ID,
    email: 'user@example.com',
    passwordHash: '$argon2id$hash',
    status,
  });
}

describe('SessionAccessService', () => {
  it('returns only the verified user id for an active user', async () => {
    const { service, tokens } = setup(user(USER_STATUSES.ACTIVE));

    await expect(service.authenticate('access.jwt')).resolves.toEqual({
      userId: USER_ID,
    });
    expect(tokens.verify).toHaveBeenCalledWith('access.jwt', 'access');
  });

  it.each([
    'missing',
    'malformed',
    'signature',
    'expired',
    'claims',
    'token_use',
  ])(
    'rejects a %s token with invalid_session and logs the category',
    async (category) => {
      const { service, tokens, users, audit } = setup(
        user(USER_STATUSES.ACTIVE),
      );
      tokens.verify.mockReturnValue({ ok: false, category });

      await expect(
        service.authenticate('bad', { ip: '203.0.113.9' }),
      ).rejects.toThrow(InvalidSessionError);
      expect(users.findStatusById).not.toHaveBeenCalled();
      expect(audit.record).toHaveBeenCalledWith('auth.access.denied', {
        category,
        userId: undefined,
        ip: '203.0.113.9',
      });
    },
  );

  it.each([
    USER_STATUSES.PENDING,
    USER_STATUSES.BLOCKED,
    USER_STATUSES.DELETING,
    USER_STATUSES.DELETED,
  ])('rejects a %s user as user_inactive', async (status) => {
    const { service, audit } = setup(user(status));

    await expect(service.authenticate('access.jwt')).rejects.toThrow(
      InvalidSessionError,
    );
    expect(audit.record).toHaveBeenCalledWith(
      'auth.access.denied',
      expect.objectContaining({ category: 'user_inactive', userId: USER_ID }),
    );
  });

  it('rejects a token whose user no longer exists', async () => {
    const { service } = setup(null);
    await expect(service.authenticate('access.jwt')).rejects.toThrow(
      InvalidSessionError,
    );
  });

  it('propagates a database outage as 503, not 401', async () => {
    const { service, users } = setup(null);
    users.findStatusById.mockRejectedValue(
      new ServiceUnavailableError(UNAVAILABLE_DEPENDENCIES.DATABASE),
    );
    await expect(service.authenticate('access.jwt')).rejects.toThrow(
      ServiceUnavailableError,
    );
  });

  it('verifies refresh tokens as refresh and audits failures as refresh events', async () => {
    const { service, tokens, audit } = setup(user(USER_STATUSES.ACTIVE));
    tokens.verify.mockReturnValue({ ok: false, category: 'token_use' });

    await expect(service.authenticateRefresh('access.jwt')).rejects.toThrow(
      InvalidSessionError,
    );
    expect(tokens.verify).toHaveBeenCalledWith('access.jwt', 'refresh');
    expect(audit.record).toHaveBeenCalledWith(
      'auth.refresh.failed',
      expect.objectContaining({ category: 'token_use' }),
    );
  });
});
