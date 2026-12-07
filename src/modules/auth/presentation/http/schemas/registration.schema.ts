import Joi from 'joi';

export const registerSchema = Joi.object({
  email: Joi.string()
    .trim()
    .lowercase()
    .email({ tlds: { allow: false } })
    .max(320)
    .required(),
  password: Joi.string()
    .min(8)
    .max(128)
    .pattern(/^[^\p{Cc}]+$/u)
    .pattern(/\S/)
    .required(),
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
