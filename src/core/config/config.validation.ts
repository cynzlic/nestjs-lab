import * as Joi from 'joi';
import { Config } from './config.types';

export const configValidationSchema = Joi.object<Config>({
  PORT: Joi.number().port().required(),
  NODE_ENV: Joi.string().valid('development', 'production').required(),

  COOKIE_SECRET: Joi.string().required(),

  HEALTH_CHECK_ENABLED: Joi.boolean().optional().default(false),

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

  MAIL_FROM: Joi.string().email().default('noreply@example.local'),
  APP_PUBLIC_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .default('http://localhost:3000'),
  SMTP_HOST: Joi.string().hostname().default('localhost'),
  SMTP_PORT: Joi.number().port().default(1025),
});
