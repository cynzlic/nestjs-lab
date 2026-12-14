import type { DataSource } from 'typeorm';
import { ServiceUnavailableError } from '@auth/domain/errors/auth.errors';
import { UserLookupService } from './user-lookup.service';

function setup(findOne: jest.Mock) {
  const audit = { record: jest.fn() };
  const dataSource = {
    getRepository: () => ({ findOne }),
  } as unknown as DataSource;
  return { service: new UserLookupService(dataSource, audit), audit };
}

describe('UserLookupService', () => {
  it('finds users by id and by normalized email', async () => {
    const findOne = jest.fn().mockResolvedValue(null);
    const { service } = setup(findOne);

    await service.findById('user-1');
    await service.findByEmail('user@example.com');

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

    await expect(service.findById('user-1')).rejects.toThrow(
      ServiceUnavailableError,
    );
    expect(audit.record).toHaveBeenCalledWith('auth.dependency.unavailable', {
      dependency: 'database',
    });
  });

  it('rethrows programming errors unchanged', async () => {
    const bug = new TypeError('bug');
    const { service } = setup(jest.fn().mockRejectedValue(bug));
    await expect(service.findByEmail('x@example.com')).rejects.toBe(bug);
  });
});
