import { ForbiddenException, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { RoleQueryService } from '@/modules/rbac/application/services/role-query.service';
import { RolesGuard } from './roles.guard';

function contextFor(auth?: { userId: string }): ExecutionContext {
  return {
    getHandler: () => undefined,
    getClass: () => undefined,
    switchToHttp: () => ({ getRequest: () => ({ auth }) }),
  } as unknown as ExecutionContext;
}

describe('RolesGuard', () => {
  const findRoleNames = jest.fn();
  const reflector = new Reflector();
  const guard = new RolesGuard(reflector, {
    findRoleNames,
  } as unknown as RoleQueryService);
  let required: string[] | undefined;

  beforeEach(() => {
    findRoleNames.mockReset();
    jest
      .spyOn(reflector, 'getAllAndOverride')
      .mockImplementation(() => required);
  });

  it('allows routes without role requirements and skips the DB', async () => {
    required = undefined;
    await expect(guard.canActivate(contextFor())).resolves.toBe(true);
    expect(findRoleNames).not.toHaveBeenCalled();
  });

  it('allows the user when the database currently assigns a required role', async () => {
    required = ['user'];
    findRoleNames.mockResolvedValue(['user']);

    await expect(
      guard.canActivate(contextFor({ userId: 'user-1' })),
    ).resolves.toBe(true);
    expect(findRoleNames).toHaveBeenCalledWith('user-1');
  });

  it('denies as soon as the role is removed in the database (no token reissue)', async () => {
    required = ['user'];
    findRoleNames.mockResolvedValueOnce(['user']).mockResolvedValueOnce([]);
    const context = contextFor({ userId: 'user-1' });

    await expect(guard.canActivate(context)).resolves.toBe(true);
    await expect(guard.canActivate(context)).rejects.toThrow(
      ForbiddenException,
    );
  });

  it('denies when no verified principal is attached', async () => {
    required = ['user'];
    await expect(guard.canActivate(contextFor())).rejects.toThrow(
      ForbiddenException,
    );
  });
});
