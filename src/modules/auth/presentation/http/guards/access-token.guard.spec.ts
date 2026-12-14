import type { ExecutionContext } from '@nestjs/common';
import type { SessionAccessService } from '@auth/application/services/session-access.service';
import { InvalidSessionError } from '@auth/domain/errors/auth.errors';
import { AccessTokenGuard } from './access-token.guard';

function contextFor(request: Record<string, unknown>): ExecutionContext {
  return {
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
}

describe('AccessTokenGuard', () => {
  const authenticate = jest.fn();
  const guard = new AccessTokenGuard({
    authenticate,
  } as unknown as SessionAccessService);

  beforeEach(() => authenticate.mockReset());

  it('reads the access_token cookie and attaches only { userId }', async () => {
    authenticate.mockResolvedValue({ userId: 'user-1', extra: 'ignored' });
    const request: Record<string, unknown> = {
      cookies: { access_token: 'access.jwt' },
      headers: { authorization: 'Bearer other.jwt' },
      ip: '192.0.2.1',
    };

    await expect(guard.canActivate(contextFor(request))).resolves.toBe(true);
    expect(authenticate).toHaveBeenCalledWith('access.jwt', {
      ip: '192.0.2.1',
    });
    expect(request.auth).toEqual({ userId: 'user-1' });
  });

  it('ignores Authorization headers: no cookie means a missing token', async () => {
    authenticate.mockRejectedValue(new InvalidSessionError());
    const request = {
      headers: { authorization: 'Bearer some.jwt' },
      ip: '192.0.2.1',
    };

    await expect(guard.canActivate(contextFor(request))).rejects.toThrow(
      InvalidSessionError,
    );
    expect(authenticate).toHaveBeenCalledWith(undefined, { ip: '192.0.2.1' });
  });
});
