import * as Joi from 'joi';
import type { ConfigExtension } from './config.extension';

export const coreConfigSchema = Joi.object({
  PORT: Joi.number().port().required(),
  NODE_ENV: Joi.string().valid('development', 'production').required(),

  COOKIE_SECRET: Joi.string().required(),
  APP_PUBLIC_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .default('http://localhost:3000'),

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
});

export type ConfigValidator = (
  rawEnv: Record<string, unknown>,
) => Record<string, unknown>;

export function createConfigValidator(
  extensions: readonly ConfigExtension[] = [],
): ConfigValidator {
  const schema = extensions.reduce(
    (combined, extension) => combined.keys(extension.schema),
    coreConfigSchema,
  );

  return (rawEnv) => {
    const result = schema.validate(rawEnv, {
      allowUnknown: true,
      abortEarly: false,
    });
    if (result.error) {
      throw new Error(`Config validation error: ${result.error.message}`);
    }
    const validated = result.value as Record<string, unknown>;
    for (const extension of extensions) {
      extension.validate?.(validated);
    }
    return validated;
  };
}
