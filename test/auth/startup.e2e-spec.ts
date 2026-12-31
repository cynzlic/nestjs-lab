import type { TestingModule } from '@nestjs/testing';
import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';

type TestingApi = typeof import('@nestjs/testing');
type ConfigModuleApi = typeof import('@/core/config/config.module');
type AuthConfigApi = typeof import('@/modules/auth/config/auth.config');
type ConfigServiceApi = typeof import('@/core/config/config.service');

const BASE_ENV: Record<string, string> = {
  ...TEST_AUTH_ENV,
  PORT: '3000',
  NODE_ENV: 'development',
  COOKIE_SECRET: 'cookie-secret-for-tests-only-0000',
  POSTGRES_HOST: 'localhost',
  POSTGRES_PORT: '5432',
  POSTGRES_USER: 'tests',
  POSTGRES_PASSWORD: 'tests',
  POSTGRES_DB: 'tests',
};

describe('Startup configuration checks (integration)', () => {
  const originalEnv = process.env;

  afterEach(() => {
    process.env = originalEnv;
  });

  const boot = async (
    overrides: Record<string, string>,
  ): Promise<{ moduleRef: TestingModule; api: ConfigServiceApi }> => {
    process.env = { ...originalEnv, ...BASE_ENV, ...overrides };
    jest.resetModules();
    const { Test } = jest.requireActual<TestingApi>('@nestjs/testing');
    const { ConfigModule } = jest.requireActual<ConfigModuleApi>(
      '@/core/config/config.module',
    );
    const { AUTH_CONFIG } = jest.requireActual<AuthConfigApi>(
      '@/modules/auth/config/auth.config',
    );
    const api = jest.requireActual<ConfigServiceApi>(
      '@/core/config/config.service',
    );
    const moduleRef = await Test.createTestingModule({
      imports: [ConfigModule.forRoot({ extensions: [AUTH_CONFIG] })],
    }).compile();
    return { moduleRef, api };
  };

  it('boots with distinct keys of at least 32 bytes', async () => {
    const { moduleRef, api } = await boot({});

    expect(moduleRef.get(api.ConfigService).get('JWT_ISSUER')).toBe(
      TEST_AUTH_ENV.JWT_ISSUER,
    );
  });

  it.each([
    ['JWT_ACCESS_SECRET', 'empty', ''],
    ['JWT_REFRESH_SECRET', 'empty', ''],
    ['LOGIN_CHALLENGE_HMAC_KEY', 'empty', ''],
    ['JWT_ACCESS_SECRET', '31-byte', 'Q7w!e9R2t5Y8u1I4o6P3a0S-d2F5g8H'],
    ['JWT_REFRESH_SECRET', 'shared', TEST_AUTH_ENV.JWT_ACCESS_SECRET],
    ['LOGIN_CHALLENGE_HMAC_KEY', 'shared', TEST_AUTH_ENV.JWT_REFRESH_SECRET],
    [
      'JWT_ACCESS_SECRET',
      'placeholder',
      'changeme-changeme-changeme-changeme-1234',
    ],
    ['JWT_REFRESH_SECRET', 'low-entropy', 'a'.repeat(40)],
    ['JWT_ISSUER', 'empty', ''],
    ['JWT_AUDIENCE', 'empty', ''],
  ])(
    'refuses to start with %s (%s) and names the key without echoing values',
    async (key, _kind, value) => {
      const error = await boot({ [key]: value }).then(
        () => null,
        (reason: unknown) => reason as Error,
      );

      expect(error?.message).toContain(key);
      for (const secret of [value, ...Object.values(TEST_AUTH_ENV)]) {
        if (secret.length >= 32) {
          expect(error?.message).not.toContain(secret);
        }
      }
    },
  );
});
