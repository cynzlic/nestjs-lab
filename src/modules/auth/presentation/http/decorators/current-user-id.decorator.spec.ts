import { InvalidSessionError } from '@auth/domain/errors/auth.errors';
import {
  currentUserIdOf,
  type AuthenticatedRequest,
} from './current-user-id.decorator';

describe('currentUserIdOf', () => {
  it('returns the user id attached by the authorization guard', () => {
    expect(
      currentUserIdOf({ auth: { userId: 'u1' } } as AuthenticatedRequest),
    ).toBe('u1');
  });

  it('fails closed when no verified principal is attached', () => {
    expect(() => currentUserIdOf({} as AuthenticatedRequest)).toThrow(
      InvalidSessionError,
    );
  });
});
