import type * as Joi from 'joi';

export interface ConfigExtension {
  readonly schema: Joi.PartialSchemaMap;
  readonly validate?: (config: Record<string, unknown>) => void;
}
