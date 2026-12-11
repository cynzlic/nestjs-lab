import { Logger } from '@nestjs/common';

import { SafeQueryLogger } from './safe-query.logger';

describe('SafeQueryLogger', () => {
  const secretParams = ['$argon2id$v=19$m=65536$secret-hash', 'hmac-of-otp'];
  let output: string[];

  beforeEach(() => {
    output = [];
    const capture = (message: unknown) => {
      output.push(String(message));
    };
    jest.spyOn(Logger.prototype, 'debug').mockImplementation(capture);
    jest.spyOn(Logger.prototype, 'error').mockImplementation(capture);
    jest.spyOn(Logger.prototype, 'warn').mockImplementation(capture);
    jest.spyOn(Logger.prototype, 'log').mockImplementation(capture);
  });

  afterEach(() => jest.restoreAllMocks());

  const expectNoSecrets = () => {
    for (const line of output) {
      for (const secret of secretParams) {
        expect(line).not.toContain(secret);
      }
    }
  };

  it('logs the SQL text of a query without its parameters', () => {
    const logger = new SafeQueryLogger();
    const query =
      'INSERT INTO "users"("email", "password_hash") VALUES ($1, $2)';

    // TypeORM passes parameters positionally; the logger must drop them.
    (logger.logQuery as (q: string, p: unknown[]) => void)(query, secretParams);

    expect(output).toEqual([query]);
    expectNoSecrets();
  });

  it('logs only the error message of a failed query, not driver details or parameters', () => {
    const logger = new SafeQueryLogger();
    const error = Object.assign(
      new Error('duplicate key value violates unique constraint'),
      { detail: 'Key (email)=(user@example.com) already exists.' },
    );

    (logger.logQueryError as (e: Error, q: string, p: unknown[]) => void)(
      error,
      'INSERT INTO "users"',
      secretParams,
    );

    expect(output).toHaveLength(1);
    expect(output[0]).toContain('duplicate key value');
    expect(output[0]).not.toContain('user@example.com');
    expectNoSecrets();
  });

  it('logs slow queries without their parameters', () => {
    const logger = new SafeQueryLogger();

    (logger.logQuerySlow as (t: number, q: string, p: unknown[]) => void)(
      1500,
      'SELECT 1',
      secretParams,
    );

    expect(output).toEqual(['slow query (1500ms): SELECT 1']);
    expectNoSecrets();
  });
});
