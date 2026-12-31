import { RolesUnavailableError, type RolesService } from '@/modules/rbac';
import { USER_STATUSES } from '@/modules/users';
import { UserEntity } from '@/modules/users/user.entity';
import {
  InvalidSessionError,
  ServiceUnavailableError,
} from '@auth/shared/auth.errors';
import type { AuthAuditLogger } from '@auth/shared/auth-audit.logger';
import { CurrentUserService } from './current-user.service';
import type { UserLookupService } from '@auth/shared/user-lookup.service';

function setup(
  user: UserEntity | null,
  findRoleNames = jest.fn().mockResolvedValue(['user']),
) {
  const users = { findAccountById: jest.fn().mockResolvedValue(user) };
  const audit = { record: jest.fn() };
  const service = new CurrentUserService(
    users as unknown as UserLookupService,
    { findRoleNames } as unknown as RolesService,
    audit as unknown as AuthAuditLogger,
  );
  return { service, audit };
}

describe('CurrentUserService', () => {
  it('returns id, email and live roles without secrets', async () => {
    const user = Object.assign(new UserEntity(), {
      id: 'user-1',
      email: 'user@example.com',
      passwordHash: '$argon2id$hash',
      status: USER_STATUSES.ACTIVE,
    });

    await expect(setup(user).service.getProfile('user-1')).resolves.toEqual({
      id: 'user-1',
      email: 'user@example.com',
      roles: ['user'],
    });
  });

  it('maps a role lookup outage to 503 and audits it', async () => {
    const user = Object.assign(new UserEntity(), {
      id: 'user-1',
      email: 'user@example.com',
      status: USER_STATUSES.ACTIVE,
    });
    const { service, audit } = setup(
      user,
      jest.fn().mockRejectedValue(new RolesUnavailableError()),
    );

    await expect(service.getProfile('user-1')).rejects.toThrow(
      ServiceUnavailableError,
    );
    expect(audit.record).toHaveBeenCalledWith('auth.dependency.unavailable', {
      dependency: 'database',
    });
  });

  it('rejects a user that became inactive', async () => {
    const user = Object.assign(new UserEntity(), {
      id: 'user-1',
      status: USER_STATUSES.BLOCKED,
    });
    await expect(setup(user).service.getProfile('user-1')).rejects.toThrow(
      InvalidSessionError,
    );
  });
});
