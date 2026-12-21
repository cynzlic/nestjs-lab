import type { ArgumentsHost } from '@nestjs/common';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@auth/domain/errors/auth.errors';
import {
  AuthorizationUnavailableError,
  OwnershipDeniedError,
  PermissionDeniedError,
  ResourceNotFoundError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import { AuthorizationExceptionFilter } from './authorization-exception.filter';

function replyMock() {
  const reply = {
    header: jest.fn(),
    code: jest.fn(),
    send: jest.fn(),
  };
  reply.header.mockReturnValue(reply);
  reply.code.mockReturnValue(reply);
  return reply;
}

function hostFor(reply: ReturnType<typeof replyMock>): ArgumentsHost {
  return {
    switchToHttp: () => ({ getResponse: () => reply }),
  } as unknown as ArgumentsHost;
}

describe('AuthorizationExceptionFilter', () => {
  const filter = new AuthorizationExceptionFilter();

  it.each([
    [new InvalidSessionError(), 401, 'invalid_session'],
    [new CsrfRejectedError(), 403, 'csrf_rejected'],
    [new PermissionDeniedError(), 403, 'permission_denied'],
    [new OwnershipDeniedError(), 403, 'ownership_denied'],
    [new ResourceNotFoundError(), 404, 'not_found'],
    [
      new AuthorizationUnavailableError('rbac_policy'),
      503,
      'authorization_unavailable',
    ],
  ])('maps %p to %i with only code and message', (error, status, code) => {
    const reply = replyMock();
    filter.catch(error, hostFor(reply));

    expect(reply.code).toHaveBeenCalledWith(status);
    expect(reply.header).toHaveBeenCalledWith('Cache-Control', 'no-store');
    const [body] = reply.send.mock.calls[0] as [Record<string, unknown>];
    expect(Object.keys(body).sort()).toEqual(['code', 'message']);
    expect(body.code).toBe(code);
  });

  it('does not leak the failing dependency', () => {
    const reply = replyMock();
    filter.catch(new AuthorizationUnavailableError('users_db'), hostFor(reply));
    expect(JSON.stringify(reply.send.mock.calls)).not.toContain('users_db');
  });
});
