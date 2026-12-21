import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import {
  AUTH_SIGNING_KEY_NAMES,
  assertAuthKeys,
  findAuthKeyProblems,
} from './auth-keys.validation';
import { configValidationSchema, validateConfig } from './config.validation';

const BASE_ENV = {
  PORT: 3000,
  NODE_ENV: 'development',
  COOKIE_SECRET: 'cookie-secret',
  POSTGRES_HOST: 'localhost',
  POSTGRES_PORT: 5432,
  POSTGRES_USER: 'u',
  POSTGRES_PASSWORD: 'p',
  POSTGRES_DB: 'db',
  ...TEST_AUTH_ENV,
};

const PRODUCTION_ENV = {
  ...BASE_ENV,
  NODE_ENV: 'production',
  PUBLIC_API_BASE_URL: 'https://api.example.test',
  PHOTO_STORAGE_DRIVER: 's3',
  PHOTO_STORAGE_S3_REGION: 'eu-central-1',
  PHOTO_STORAGE_S3_BUCKET: 'photos',
  PHOTO_STORAGE_S3_ACCESS_KEY_ID: 'access-key-id',
  PHOTO_STORAGE_S3_SECRET_ACCESS_KEY: 'secret-access-key',
};

describe('findAuthKeyProblems', () => {
  it('accepts three distinct random keys of at least 32 bytes', () => {
    expect(findAuthKeyProblems(TEST_AUTH_ENV)).toEqual([]);
  });

  it.each(AUTH_SIGNING_KEY_NAMES)('rejects a missing %s', (name) => {
    const env = { ...TEST_AUTH_ENV, [name]: undefined };
    expect(findAuthKeyProblems(env)).toEqual([`${name} is missing or empty`]);
  });

  it.each(AUTH_SIGNING_KEY_NAMES)('rejects an empty %s', (name) => {
    const env = { ...TEST_AUTH_ENV, [name]: '' };
    expect(findAuthKeyProblems(env)).toEqual([`${name} is missing or empty`]);
  });

  it.each(AUTH_SIGNING_KEY_NAMES)('rejects a 31-byte %s', (name) => {
    const env = { ...TEST_AUTH_ENV, [name]: 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1d' };
    expect(findAuthKeyProblems(env)).toEqual([
      `${name} must be at least 32 bytes`,
    ]);
  });

  it('counts bytes, not characters', () => {
    const env = { ...TEST_AUTH_ENV, JWT_ACCESS_SECRET: 'жщфыячсмитьбюэхз' };
    expect(findAuthKeyProblems(env)).toEqual([]);
  });

  it('rejects placeholder and test values', () => {
    const env = {
      ...TEST_AUTH_ENV,
      JWT_ACCESS_SECRET: 'changeme-changeme-changeme-0123456789',
    };
    expect(findAuthKeyProblems(env)).toEqual([
      'JWT_ACCESS_SECRET looks like a placeholder or test value',
    ]);
  });

  it('rejects low-entropy repeated values', () => {
    const env = { ...TEST_AUTH_ENV, JWT_REFRESH_SECRET: 'ab'.repeat(20) };
    expect(findAuthKeyProblems(env)).toEqual([
      'JWT_REFRESH_SECRET has too little entropy',
    ]);
  });

  it('rejects one key shared between access, refresh and challenge', () => {
    const env = {
      ...TEST_AUTH_ENV,
      JWT_REFRESH_SECRET: TEST_AUTH_ENV.JWT_ACCESS_SECRET,
      LOGIN_CHALLENGE_HMAC_KEY: TEST_AUTH_ENV.JWT_ACCESS_SECRET,
    };
    expect(findAuthKeyProblems(env)).toEqual([
      'JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be distinct',
      'JWT_ACCESS_SECRET and LOGIN_CHALLENGE_HMAC_KEY must be distinct',
      'JWT_REFRESH_SECRET and LOGIN_CHALLENGE_HMAC_KEY must be distinct',
    ]);
  });

  it('rejects reuse of the registration HMAC key', () => {
    const env = {
      ...TEST_AUTH_ENV,
      VERIFICATION_HMAC_SECRET: TEST_AUTH_ENV.LOGIN_CHALLENGE_HMAC_KEY,
    };
    expect(findAuthKeyProblems(env)).toEqual([
      'LOGIN_CHALLENGE_HMAC_KEY and VERIFICATION_HMAC_SECRET must be distinct',
    ]);
  });

  it('never echoes key values in the problem list', () => {
    const weak = 'my-very-secret-but-too-short';
    const problems = findAuthKeyProblems({
      ...TEST_AUTH_ENV,
      JWT_ACCESS_SECRET: weak,
    });
    expect(problems.join(' ')).not.toContain(weak);
  });
});

describe('assertAuthKeys', () => {
  it('throws with every problem when keys are invalid', () => {
    expect(() => assertAuthKeys({})).toThrow(
      /JWT_ACCESS_SECRET is missing.*JWT_REFRESH_SECRET is missing.*LOGIN_CHALLENGE_HMAC_KEY is missing/,
    );
  });

  it('does not throw for valid keys', () => {
    expect(() => assertAuthKeys(TEST_AUTH_ENV)).not.toThrow();
  });
});

describe('validateConfig (startup)', () => {
  it('returns the validated config with defaults applied', () => {
    const config = validateConfig({ ...BASE_ENV });
    expect(config.AUTH_COOKIE_SAME_SITE).toBe('strict');
    expect(config.JWT_ISSUER).toBe(TEST_AUTH_ENV.JWT_ISSUER);
  });

  it.each(['JWT_ISSUER', 'JWT_AUDIENCE'])(
    'fails startup when %s is missing',
    (name) => {
      expect(() => validateConfig({ ...BASE_ENV, [name]: undefined })).toThrow(
        new RegExp(`"${name}" is required`),
      );
    },
  );

  it('fails startup when a key is shorter than 32 bytes, without printing it', () => {
    const short = 'Short-Key-1234567890';
    expect(() =>
      validateConfig({ ...BASE_ENV, JWT_ACCESS_SECRET: short }),
    ).toThrow(/JWT_ACCESS_SECRET must be at least 32 bytes/);
    try {
      validateConfig({ ...BASE_ENV, JWT_ACCESS_SECRET: short });
    } catch (error) {
      expect((error as Error).message).not.toContain(short);
    }
  });

  it.each(['*', 'https://app.test/', 'https://ok.test,https://*.evil.test'])(
    'fails startup when AUTH_TRUSTED_ORIGINS contains a non-exact origin (%s)',
    (origins) => {
      expect(() =>
        validateConfig({ ...BASE_ENV, AUTH_TRUSTED_ORIGINS: origins }),
      ).toThrow(/AUTH_TRUSTED_ORIGINS/);
    },
  );

  it('refuses to publish OpenAPI in production', () => {
    expect(() =>
      validateConfig({
        ...PRODUCTION_ENV,
        OPENAPI_ENABLED: 'true',
      }),
    ).toThrow(/OPENAPI_ENABLED/);
    expect(validateConfig(PRODUCTION_ENV).OPENAPI_ENABLED).toBe(false);
  });

  it('defaults photo storage to the local driver outside production', () => {
    const config = validateConfig(BASE_ENV);
    expect(config.PHOTO_STORAGE_DRIVER).toBe('fs');
    expect(config.PUBLIC_API_BASE_URL).toMatch(/^https:\/\//);
  });

  it('refuses the local photo storage driver in production', () => {
    expect(() =>
      validateConfig({ ...PRODUCTION_ENV, PHOTO_STORAGE_DRIVER: 'fs' }),
    ).toThrow(/PHOTO_STORAGE_DRIVER/);
  });

  it('requires S3 settings when the S3 driver is selected', () => {
    expect(() =>
      validateConfig({
        ...PRODUCTION_ENV,
        PHOTO_STORAGE_S3_BUCKET: undefined,
      }),
    ).toThrow(/PHOTO_STORAGE_S3_BUCKET/);
  });

  it.each(['http://api.example.test', 'not a url'])(
    'rejects a non-https PUBLIC_API_BASE_URL %s',
    (url) => {
      expect(() =>
        validateConfig({ ...BASE_ENV, PUBLIC_API_BASE_URL: url }),
      ).toThrow(/PUBLIC_API_BASE_URL/);
    },
  );

  it.each([
    'https://user:pass@api.example.test',
    'https://user@api.example.test',
    'https://api.example.test/?a=1',
    'https://api.example.test?',
    'https://api.example.test/#frag',
  ])(
    'rejects PUBLIC_API_BASE_URL with userinfo, query or fragment: %s',
    (url) => {
      expect(() =>
        validateConfig({ ...BASE_ENV, PUBLIC_API_BASE_URL: url }),
      ).toThrow(/PUBLIC_API_BASE_URL/);
    },
  );

  it('accepts a bare https PUBLIC_API_BASE_URL with a path prefix', () => {
    expect(
      validateConfig({
        ...BASE_ENV,
        PUBLIC_API_BASE_URL: 'https://api.example.test/v1',
      }).PUBLIC_API_BASE_URL,
    ).toBe('https://api.example.test/v1');
  });

  it('requires an https S3 endpoint in production only', () => {
    expect(() =>
      validateConfig({
        ...PRODUCTION_ENV,
        PHOTO_STORAGE_S3_ENDPOINT: 'http://minio:9000',
      }),
    ).toThrow(/PHOTO_STORAGE_S3_ENDPOINT/);
    expect(
      validateConfig({
        ...PRODUCTION_ENV,
        PHOTO_STORAGE_S3_ENDPOINT: 'https://s3.example.test',
      }).PHOTO_STORAGE_S3_ENDPOINT,
    ).toBe('https://s3.example.test');
    expect(
      validateConfig({
        ...BASE_ENV,
        PHOTO_STORAGE_S3_ENDPOINT: 'http://minio:9000',
      }).PHOTO_STORAGE_S3_ENDPOINT,
    ).toBe('http://minio:9000');
  });

  it('applies photo size and S3 timeout defaults', () => {
    const config = validateConfig(BASE_ENV);
    expect(config.PHOTO_MAX_BYTES).toBe(5 * 1024 * 1024);
    expect(config.PHOTO_STORAGE_S3_CONNECT_TIMEOUT_MS).toBe(2000);
    expect(config.PHOTO_STORAGE_S3_REQUEST_TIMEOUT_MS).toBe(5000);
  });

  it('requires PUBLIC_API_BASE_URL in production', () => {
    expect(() =>
      validateConfig({ ...PRODUCTION_ENV, PUBLIC_API_BASE_URL: undefined }),
    ).toThrow(/PUBLIC_API_BASE_URL/);
  });

  it('accepts a list of exact trusted origins', () => {
    const config = validateConfig({
      ...BASE_ENV,
      AUTH_TRUSTED_ORIGINS: 'https://app.test, http://localhost:4200',
    });
    expect(config.AUTH_TRUSTED_ORIGINS).toBe(
      'https://app.test, http://localhost:4200',
    );
  });

  it('rejects an unknown SameSite mode', () => {
    const { error } = configValidationSchema.validate(
      { ...BASE_ENV, AUTH_COOKIE_SAME_SITE: 'lax' },
      { allowUnknown: true },
    );
    expect(error?.message).toContain('AUTH_COOKIE_SAME_SITE');
  });
});
