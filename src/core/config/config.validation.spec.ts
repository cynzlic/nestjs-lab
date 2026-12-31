import * as Joi from 'joi';
import { createConfigValidator } from './config.validation';

const CORE_ENV = {
  PORT: '3000',
  NODE_ENV: 'development',
  COOKIE_SECRET: 'cookie-secret',
  POSTGRES_HOST: 'localhost',
  POSTGRES_PORT: '5432',
  POSTGRES_USER: 'u',
  POSTGRES_PASSWORD: 'p',
  POSTGRES_DB: 'db',
};

describe('createConfigValidator', () => {
  it('validates and converts core keys with defaults applied', () => {
    const config = createConfigValidator()({ ...CORE_ENV });

    expect(config.PORT).toBe(3000);
    expect(config.HEALTH_CHECK_ENABLED).toBe(false);
    expect(config.APP_PUBLIC_URL).toBe('http://localhost:3000');
  });

  it('fails when a required core key is missing', () => {
    expect(() =>
      createConfigValidator()({ ...CORE_ENV, POSTGRES_DB: undefined }),
    ).toThrow(/"POSTGRES_DB" is required/);
  });

  it('applies module extension schemas and validators after core validation', () => {
    const validate = jest.fn();
    const validator = createConfigValidator([
      { schema: { FEATURE_LIMIT: Joi.number().default(7) }, validate },
    ]);

    const config = validator({ ...CORE_ENV });

    expect(config.FEATURE_LIMIT).toBe(7);
    expect(validate).toHaveBeenCalledWith(config);
  });

  it('rejects invalid extension values', () => {
    const validator = createConfigValidator([
      { schema: { FEATURE_MODE: Joi.string().valid('a', 'b').required() } },
    ]);

    expect(() => validator({ ...CORE_ENV, FEATURE_MODE: 'c' })).toThrow(
      /FEATURE_MODE/,
    );
  });

  it('propagates a failing extension validator', () => {
    const validator = createConfigValidator([
      {
        schema: {},
        validate: () => {
          throw new Error('bad module config');
        },
      },
    ]);

    expect(() => validator({ ...CORE_ENV })).toThrow('bad module config');
  });
});
