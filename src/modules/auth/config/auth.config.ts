import * as Joi from 'joi';
import type { ConfigExtension } from '@/core/config/config.extension';
import { assertAuthKeys } from './auth-keys.validation';

declare module '@/core/config/config.types' {
  interface Config {
    REGISTRATION_CONFIRMATION_REQUIRED: boolean;
    REGISTRATION_CONFIRMATION_METHOD: 'otp' | 'magic_link';
    VERIFICATION_HMAC_SECRET: string;
    REGISTRATION_RATE_LIMIT: number;
    REGISTRATION_RATE_TTL_MS: number;

    JWT_ACCESS_SECRET: string;
    JWT_REFRESH_SECRET: string;
    LOGIN_CHALLENGE_HMAC_KEY: string;
    JWT_ISSUER: string;
    JWT_AUDIENCE: string;
    AUTH_COOKIE_SAME_SITE: 'strict' | 'none';
    AUTH_TRUSTED_ORIGINS: string;

    LOGIN_EMAIL_CONFIRMATION_ENABLED: boolean;
    LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp' | 'magic_link';
    LOGIN_CONFIRM_PAGE_URL: string;

    MAIL_FROM: string;
    SMTP_HOST: string;
    SMTP_PORT: number;
  }
}

export const AUTH_CONFIG: ConfigExtension = {
  schema: {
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
    AUTH_COOKIE_SAME_SITE: Joi.string()
      .valid('strict', 'none')
      .default('strict'),
    AUTH_TRUSTED_ORIGINS: Joi.string().allow('').default(''),

    LOGIN_EMAIL_CONFIRMATION_ENABLED: Joi.boolean().default(false),
    LOGIN_EMAIL_CONFIRMATION_METHOD: Joi.string()
      .valid('otp', 'magic_link')
      .default('otp'),
    LOGIN_CONFIRM_PAGE_URL: Joi.string()
      .uri({ scheme: ['http', 'https'] })
      .default('http://localhost:4200/login/confirm'),

    MAIL_FROM: Joi.string().email().default('noreply@example.local'),
    SMTP_HOST: Joi.string().hostname().default('localhost'),
    SMTP_PORT: Joi.number().port().default(1025),
  },
  validate: assertAuthKeys,
};
