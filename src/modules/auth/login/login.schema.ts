import Joi from 'joi';
import { emailField } from '@auth/registration/registration.schema';

export const MAX_PASSWORD_LENGTH = 128;

export interface LoginRequestBody {
  email: string;
  password: string;
}

export type LoginConfirmRequestBody =
  | { attemptId: string; code: string }
  | { token: string };

export interface LoginResendRequestBody {
  attemptId: string;
}

const MAGIC_LINK_TOKEN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/i;

const attemptIdField = Joi.string()
  .guid()
  .messages({ 'string.guid': 'attemptId must be a valid UUID' });

export const loginSchema = Joi.object<LoginRequestBody>({
  email: emailField,
  password: Joi.string()
    .max(MAX_PASSWORD_LENGTH)
    .required()
    .messages({
      'string.max': `Password must not exceed ${MAX_PASSWORD_LENGTH} characters`,
    }),
});

export const loginConfirmSchema = Joi.object<LoginConfirmRequestBody>({
  attemptId: attemptIdField,
  code: Joi.string()
    .pattern(/^\d{6}$/)
    .messages({ 'string.pattern.base': 'Code must be exactly 6 digits' }),
  token: Joi.string()
    .pattern(MAGIC_LINK_TOKEN)
    .messages({ 'string.pattern.base': 'Token format is invalid' }),
})
  .xor('code', 'token')
  .with('code', 'attemptId')
  .without('token', 'attemptId');

export const loginResendSchema = Joi.object<LoginResendRequestBody>({
  attemptId: attemptIdField.required(),
});
