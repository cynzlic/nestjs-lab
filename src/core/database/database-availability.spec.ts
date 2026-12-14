import { QueryFailedError } from 'typeorm';
import { isDatabaseUnavailableError } from './database-availability';

function withCode(code: string): Error {
  return Object.assign(new Error('driver error'), { code });
}

describe('isDatabaseUnavailableError', () => {
  it.each([
    'ECONNREFUSED',
    'ECONNRESET',
    'ETIMEDOUT',
    '08006',
    '08001',
    '57P01',
    '53300',
  ])('treats driver code %s as unavailable', (code) => {
    expect(isDatabaseUnavailableError(withCode(code))).toBe(true);
  });

  it('reads the code from a QueryFailedError driver error', () => {
    const error = new QueryFailedError('SELECT 1', [], withCode('57P03'));
    expect(isDatabaseUnavailableError(error)).toBe(true);
  });

  it('does not treat constraint violations as unavailability', () => {
    const error = new QueryFailedError('INSERT', [], withCode('23505'));
    expect(isDatabaseUnavailableError(error)).toBe(false);
  });

  it('recognizes connection-terminated messages without a code', () => {
    expect(
      isDatabaseUnavailableError(
        new Error('Connection terminated unexpectedly'),
      ),
    ).toBe(true);
  });

  it.each([new TypeError('bug'), 'string', null, undefined, { code: 42 }])(
    'returns false for %p',
    (value) => {
      expect(isDatabaseUnavailableError(value)).toBe(false);
    },
  );
});
