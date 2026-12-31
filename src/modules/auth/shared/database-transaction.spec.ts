import type { DataSource } from 'typeorm';
import { EmailAlreadyTakenError, ServiceUnavailableError } from './auth.errors';
import { RolesUnavailableError } from '@/modules/rbac';
import type { AuthAuditLogger } from './auth-audit.logger';
import { guardDatabase, runInTransaction } from './database-transaction';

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

  it('audits the outage when an audit logger is supplied', async () => {
    const audit = { record: jest.fn() };
    const outage = Object.assign(new Error('down'), { code: 'ECONNREFUSED' });

    await expect(
      runInTransaction(
        dataSourceFailingWith(outage),
        () => Promise.resolve(),
        audit as unknown as AuthAuditLogger,
      ),
    ).rejects.toBeInstanceOf(ServiceUnavailableError);
    expect(audit.record).toHaveBeenCalledWith('auth.dependency.unavailable', {
      dependency: 'database',
    });
  });

  it('audits and rethrows an outage already raised inside the work', async () => {
    const audit = { record: jest.fn() };
    const signing = new ServiceUnavailableError('token_signing');

    await expect(
      guardDatabase(
        () => Promise.reject(signing),
        audit as unknown as AuthAuditLogger,
      ),
    ).rejects.toBe(signing);
    expect(audit.record).toHaveBeenCalledWith('auth.dependency.unavailable', {
      dependency: 'token_signing',
    });
  });

  it('treats an unavailable role store as a database outage', async () => {
    await expect(
      guardDatabase(() => Promise.reject(new RolesUnavailableError())),
    ).rejects.toBeInstanceOf(ServiceUnavailableError);
  });
});
