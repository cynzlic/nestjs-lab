import { makeConfig } from '@auth/testing/auth-config.fixture';
import { AuthKeysReadinessIndicator } from './auth-keys.readiness';

describe('AuthKeysReadinessIndicator', () => {
  it('is ready when all keys are valid and distinct', () => {
    const indicator = new AuthKeysReadinessIndicator(makeConfig());

    expect(indicator.key).toBe('auth_keys');
    expect(indicator.check()).toEqual({ ready: true });
  });

  it('reports the number of problems without echoing key values', () => {
    const indicator = new AuthKeysReadinessIndicator(
      makeConfig({ JWT_REFRESH_SECRET: 'too-short' }),
    );

    const status = indicator.check();

    expect(status).toEqual({ ready: false, details: { problems: 1 } });
    expect(JSON.stringify(status)).not.toContain('too-short');
  });

  it('includes the registration HMAC key in the distinctness check', () => {
    const config = makeConfig();
    const indicator = new AuthKeysReadinessIndicator(
      makeConfig({ VERIFICATION_HMAC_SECRET: config.get('JWT_ACCESS_SECRET') }),
    );

    expect(indicator.check().ready).toBe(false);
  });
});
