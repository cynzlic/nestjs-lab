import type { RoleQueryService } from '@/modules/rbac/application/services/role-query.service';
import { USER_STATUSES, UserEntity } from '@auth/domain/entities/user.entity';
import { InvalidSessionError } from '@auth/domain/errors/auth.errors';
import { CurrentUserService } from './current-user.service';
import type { UserLookupService } from './user-lookup.service';

function setup(user: UserEntity | null) {
  const users = { findById: jest.fn().mockResolvedValue(user) };
  const roles = { findRoleNames: jest.fn().mockResolvedValue(['user']) };
  return new CurrentUserService(
    users as unknown as UserLookupService,
    roles as unknown as RoleQueryService,
  );
}

describe('CurrentUserService', () => {
  it('returns id, email and live roles without secrets', async () => {
    const user = Object.assign(new UserEntity(), {
      id: 'user-1',
      email: 'user@example.com',
      passwordHash: '$argon2id$hash',
      status: USER_STATUSES.ACTIVE,
    });

    await expect(setup(user).getProfile('user-1')).resolves.toEqual({
      id: 'user-1',
      email: 'user@example.com',
      roles: ['user'],
    });
  });

  it('rejects a user that became inactive', async () => {
    const user = Object.assign(new UserEntity(), {
      id: 'user-1',
      status: USER_STATUSES.BLOCKED,
    });
    await expect(setup(user).getProfile('user-1')).rejects.toThrow(
      InvalidSessionError,
    );
  });
});
