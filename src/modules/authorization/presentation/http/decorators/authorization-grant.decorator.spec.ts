import type { AuthorizationGrant } from '@/modules/authorization/application/services/request-authorization.service';
import { AuthorizationUnavailableError } from '@/modules/authorization/domain/errors/authorization.errors';
import type { AuthorizationRequest } from '../guards/authorization.guard';
import { grantFrom } from './authorization-grant.decorator';

describe('grantFrom', () => {
  it('returns the grant attached by the guard', () => {
    const grant = { mode: 'receipt', subjectId: 'u1' } as AuthorizationGrant;
    expect(grantFrom({ authorization: grant } as AuthorizationRequest)).toBe(
      grant,
    );
  });

  it('fails closed when the guard did not run', () => {
    expect(() => grantFrom({} as AuthorizationRequest)).toThrow(
      AuthorizationUnavailableError,
    );
  });
});
