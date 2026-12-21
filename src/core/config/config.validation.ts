import * as Joi from 'joi';
import { Config } from './config.types';
import { assertAuthKeys } from './auth-keys.validation';
import { findTrustedOriginProblems } from '@/core/http/origins';

export const configValidationSchema = Joi.object<Config>({
  PORT: Joi.number().port().required(),
  NODE_ENV: Joi.string().valid('development', 'production').required(),

  COOKIE_SECRET: Joi.string().required(),

  HEALTH_CHECK_ENABLED: Joi.boolean().optional().default(false),
  OPENAPI_ENABLED: Joi.boolean()
    .optional()
    .default(false)
    .when('NODE_ENV', { is: 'production', then: Joi.valid(false) }),

  THROTTLE_GLOBAL_TTL: Joi.number().integer().positive().default(10000),
  THROTTLE_GLOBAL_LIMIT: Joi.number().integer().positive().default(10),

  POSTGRES_HOST: Joi.string().hostname().required(),
  POSTGRES_PORT: Joi.number().port().required(),
  POSTGRES_USER: Joi.string().required(),
  POSTGRES_PASSWORD: Joi.string().required(),
  POSTGRES_DB: Joi.string().required(),
  POSTGRES_SYNCHRONIZE: Joi.boolean().optional().default(false),
  POSTGRES_LOGGING: Joi.boolean().optional().default(false),
  POSTGRES_MIGRATIONS_RUN: Joi.boolean().optional().default(false),

  REGISTRATION_CONFIRMATION_REQUIRED: Joi.boolean().default(true),
  REGISTRATION_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .default('otp'),
  VERIFICATION_HMAC_SECRET: Joi.string().min(32).required(),
  REGISTRATION_RATE_LIMIT: Joi.number().integer().positive().default(5),
  REGISTRATION_RATE_TTL_MS: Joi.number().integer().positive().default(60000),

  JWT_ACCESS_SECRET: Joi.string().required(),
  JWT_REFRESH_SECRET: Joi.string().required(),
  LOGIN_CHALLENGE_HMAC_KEY: Joi.string().required(),
  JWT_ISSUER: Joi.string().trim().required(),
  JWT_AUDIENCE: Joi.string().trim().required(),
  AUTH_COOKIE_SAME_SITE: Joi.string().valid('strict', 'none').default('strict'),
  AUTH_TRUSTED_ORIGINS: Joi.string()
    .allow('')
    .default('')
    .custom((value: string, helpers) =>
      findTrustedOriginProblems(value).length === 0
        ? value
        : helpers.error('any.invalid'),
    ),

  LOGIN_EMAIL_CONFIRMATION_ENABLED: Joi.boolean().default(false),
  LOGIN_EMAIL_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .default('otp'),
  LOGIN_CONFIRM_PAGE_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .default('http://localhost:4200/login/confirm'),

  MAIL_FROM: Joi.string().email().default('noreply@example.local'),
  APP_PUBLIC_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .default('http://localhost:3000'),
  SMTP_HOST: Joi.string().hostname().default('localhost'),
  SMTP_PORT: Joi.number().port().default(1025),

  PUBLIC_API_BASE_URL: Joi.string()
    .uri({ scheme: ['https'] })
    .custom((value: string, helpers) =>
      isBareHttpsBase(value) ? value : helpers.error('any.invalid'),
    )
    .when('NODE_ENV', {
      is: 'production',
      then: Joi.required(),
      otherwise: Joi.optional().default('https://localhost:3000'),
    }),
  PHOTO_STORAGE_DRIVER: Joi.string()
    .valid('s3', 'fs')
    .when('NODE_ENV', {
      is: 'production',
      then: Joi.invalid('fs').required(),
      otherwise: Joi.optional().default('fs'),
    }),
  PHOTO_STORAGE_FS_ROOT: Joi.string().default('./var/photos'),
  PHOTO_STORAGE_S3_ENDPOINT: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .optional()
    .when('NODE_ENV', {
      is: 'production',
      then: Joi.string().uri({ scheme: ['https'] }),
    }),
  PHOTO_STORAGE_S3_REGION: Joi.string().when('PHOTO_STORAGE_DRIVER', {
    is: 's3',
    then: Joi.required(),
  }),
  PHOTO_STORAGE_S3_BUCKET: Joi.string().when('PHOTO_STORAGE_DRIVER', {
    is: 's3',
    then: Joi.required(),
  }),
  PHOTO_STORAGE_S3_ACCESS_KEY_ID: Joi.string().when('PHOTO_STORAGE_DRIVER', {
    is: 's3',
    then: Joi.required(),
  }),
  PHOTO_STORAGE_S3_SECRET_ACCESS_KEY: Joi.string().when(
    'PHOTO_STORAGE_DRIVER',
    { is: 's3', then: Joi.required() },
  ),
  PHOTO_STORAGE_S3_FORCE_PATH_STYLE: Joi.boolean().default(false),
  PHOTO_STORAGE_S3_CONNECT_TIMEOUT_MS: Joi.number()
    .integer()
    .positive()
    .default(2000),
  PHOTO_STORAGE_S3_REQUEST_TIMEOUT_MS: Joi.number()
    .integer()
    .positive()
    .default(5000),
  PHOTO_MAX_BYTES: Joi.number()
    .integer()
    .positive()
    .max(50 * 1024 * 1024)
    .default(5 * 1024 * 1024),
});

function isBareHttpsBase(value: string): boolean {
  if (/[?#@]/.test(value)) {
    return false;
  }
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.username === '' &&
      url.password === '' &&
      url.search === '' &&
      url.hash === ''
    );
  } catch {
    return false;
  }
}

export function validateConfig(
  rawEnv: Record<string, unknown>,
): Record<string, unknown> {
  const result = configValidationSchema.validate(rawEnv, {
    allowUnknown: true,
    abortEarly: false,
  });
  if (result.error) {
    throw new Error(`Config validation error: ${result.error.message}`);
  }
  const validated = result.value as unknown as Record<string, unknown>;
  assertAuthKeys(validated);
  return validated;
}
