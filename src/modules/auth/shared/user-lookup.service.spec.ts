import type { DataSource } from 'typeorm';
import { ServiceUnavailableError } from './auth.errors';
import { UsersService } from '@/modules/users';
import { UserLookupService } from './user-lookup.service';
import type { AuthAuditLogger } from '@auth/shared/auth-audit.logger';

function setup(findOne: jest.Mock) {
  const audit = { record: jest.fn() };
  const dataSource = {
    getRepository: () => ({ findOne }),
  } as unknown as DataSource;
  return {
    service: new UserLookupService(
      new UsersService(dataSource),
      audit as unknown as AuthAuditLogger,
    ),
    audit,
  };
}

describe('UserLookupService', () => {
  it('finds users by id and by normalized email', async () => {
    const findOne = jest.fn().mockResolvedValue(null);
    const { service } = setup(findOne);

    await service.findAccountById('user-1');
    await service.findCredentialsByEmail('user@example.com');

    expect(findOne).toHaveBeenNthCalledWith(1, { where: { id: 'user-1' } });
    expect(findOne).toHaveBeenNthCalledWith(2, {
      where: { email: 'user@example.com' },
    });
  });

  it('maps a database outage to ServiceUnavailableError and audits it', async () => {
    const { service, audit } = setup(
      jest
        .fn()
        .mockRejectedValue(
          Object.assign(new Error('Connection terminated unexpectedly'), {}),
        ),
    );

    await expect(service.findAccountById('user-1')).rejects.toThrow(
      ServiceUnavailableError,
    );
    expect(audit.record).toHaveBeenCalledWith('auth.dependency.unavailable', {
      dependency: 'database',
    });
  });

  it('rethrows programming errors unchanged', async () => {
    const bug = new TypeError('bug');
    const { service } = setup(jest.fn().mockRejectedValue(bug));
    await expect(service.findCredentialsByEmail('x@example.com')).rejects.toBe(
      bug,
    );
  });
});
