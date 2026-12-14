import Joi from 'joi';

export interface RegisterRequestBody {
  email: string;
  password: string;
}

export type ConfirmRequestBody =
  | { attemptId: string; code: string }
  | { token: string };

export interface ResendRequestBody {
  email: string;
}

export const passwordMessages = {
  'string.min': 'Password must be at least 8 characters long',
  'string.max': 'Password must not exceed 128 characters',
  'string.pattern.name':
    'Password must contain at least one letter and one digit, with no control characters',
} as const;

export const emailField = Joi.string()
  .trim()
  .lowercase()
  .email({ tlds: { allow: false } })
  .max(254)
  .required();

export const registerSchema = Joi.object<RegisterRequestBody>({
  email: emailField,

  password: Joi.string()
    .min(8)
    .max(128)
    .pattern(/^[^\p{Cc}]+$/u, 'no-control-chars')
    .pattern(/\p{L}/u, 'at-least-one-letter')
    .pattern(/\d/, 'at-least-one-digit')
    .required()
    .messages(passwordMessages),
});

export const confirmSchema = Joi.object<ConfirmRequestBody>({
  attemptId: Joi.string().uuid({ version: 'uuidv4' }),
  code: Joi.string()
    .pattern(/^\d{6}$/)
    .messages({ 'string.pattern.base': 'Code must be 6 digits' }),
  token: Joi.string()
    .pattern(/^[A-Za-z0-9_-]{43}$/)
    .messages({ 'string.pattern.base': 'Token format is invalid' }),
})
  .xor('code', 'token')
  .with('code', 'attemptId')
  .without('token', 'attemptId');

export const resendSchema = Joi.object<ResendRequestBody>({
  email: emailField,
});
