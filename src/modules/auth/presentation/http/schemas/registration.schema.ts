import Joi from 'joi';

export interface RegisterRequestBody {
  email: string;
  password: string;
}

export const passwordMessages = {
  'string.min': 'Password must be at least 8 characters long',
  'string.max': 'Password must not exceed 128 characters',
  'string.pattern.name':
    'Password must contain at least one letter and one digit, with no control characters',
} as const;

export const registerSchema = Joi.object<RegisterRequestBody>({
  email: Joi.string()
    .trim()
    .lowercase()
    .email({ tlds: { allow: false } })
    .max(254)
    .required(),
  password: Joi.string()
    .min(8)
    .max(128)
    .pattern(/^[^\p{Cc}]+$/u, 'no-control-chars')
    .pattern(/\p{L}/u, 'at-least-one-letter')
    .pattern(/\d/, 'at-least-one-digit')
    .required()
    .messages(passwordMessages),
}).options({
  abortEarly: false,
  stripUnknown: true,
});

export const verifyCodeSchema = Joi.object({
  attemptId: Joi.string().uuid({ version: 'uuidv4' }).required(),
  code: Joi.string()
    .pattern(/^\d{6}$/)
    .required(),
});

export const verifyLinkSchema = Joi.object({
  token: Joi.string()
    .pattern(/^[A-Za-z0-9_-]{43}$/)
    .required(),
});
