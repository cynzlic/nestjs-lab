import type { DataSource } from 'typeorm';
import {
  EmailAlreadyTakenError,
  ServiceUnavailableError,
} from '@auth/domain/errors/auth.errors';
import { runInTransaction } from './database-transaction';

function dataSourceFailingWith(error: Error): DataSource {
  return {
    transaction: () => Promise.reject(error),
  } as unknown as DataSource;
}

describe('runInTransaction', () => {
  it('returns the result of the work', async () => {
    const dataSource = {
      transaction: (work: (m: unknown) => Promise<string>) => work({}),
    } as unknown as DataSource;

    await expect(
      runInTransaction(dataSource, () => Promise.resolve('done')),
    ).resolves.toBe('done');
  });

  it('maps an unavailable database to ServiceUnavailableError', async () => {
    const outage = Object.assign(new Error('connect ECONNREFUSED'), {
      code: 'ECONNREFUSED',
    });

    const error = await runInTransaction(dataSourceFailingWith(outage), () =>
      Promise.resolve(),
    ).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(ServiceUnavailableError);
    expect((error as ServiceUnavailableError).code).toBe('service_unavailable');
  });

  it('rethrows other errors unchanged', async () => {
    const conflict = new EmailAlreadyTakenError();

    await expect(
      runInTransaction(dataSourceFailingWith(conflict), () =>
        Promise.resolve(),
      ),
    ).rejects.toBe(conflict);
  });
});
