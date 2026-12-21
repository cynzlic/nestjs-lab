import { buildCorsOptions } from './cors.options';

function decide(
  options: ReturnType<typeof buildCorsOptions>,
  origin: string | undefined,
): boolean {
  let allowed = false;
  const resolve = options.origin as (
    origin: string | undefined,
    callback: (error: Error | null, allow: boolean) => void,
  ) => void;
  resolve(origin, (_error, allow) => {
    allowed = allow;
  });
  return allowed;
}

describe('buildCorsOptions', () => {
  const options = buildCorsOptions({
    trustedOrigins: 'https://app.trusted.test,http://localhost:4200',
  });

  it('allows credentials only for exact trusted origins', () => {
    expect(options.credentials).toBe(true);
    expect(decide(options, 'https://app.trusted.test')).toBe(true);
    expect(decide(options, 'http://localhost:4200')).toBe(true);
    expect(decide(options, 'https://evil.example')).toBe(false);
    expect(decide(options, 'https://app.trusted.test.evil.example')).toBe(
      false,
    );
    expect(decide(options, undefined)).toBe(false);
  });

  it('never configures a wildcard origin', () => {
    expect(options.origin).not.toBe('*');
    expect(options.origin).not.toBe(true);
  });

  it('allows the CSRF header and any extra declared headers', () => {
    expect(options.allowedHeaders).toEqual([
      'Content-Type',
      'X-CSRF-Protection',
    ]);
    expect(
      buildCorsOptions({
        trustedOrigins: '',
        extraAllowedHeaders: ['Deletion-Receipt'],
      }).allowedHeaders,
    ).toContain('Deletion-Receipt');
  });

  it('exposes only Retry-After to cross-origin scripts', () => {
    expect(options.exposedHeaders).toEqual(['Retry-After']);
  });

  it('refuses to start with a wildcard or non-origin entry', () => {
    expect(() => buildCorsOptions({ trustedOrigins: '*' })).toThrow(
      /not exact origins/,
    );
    expect(() =>
      buildCorsOptions({ trustedOrigins: 'https://ok.test,https://x.test/a' }),
    ).toThrow(/1 trusted origin/);
  });

  it('allows no cross-origin callers when nothing is trusted', () => {
    expect(
      decide(buildCorsOptions({ trustedOrigins: '' }), 'https://a.test'),
    ).toBe(false);
  });
});
