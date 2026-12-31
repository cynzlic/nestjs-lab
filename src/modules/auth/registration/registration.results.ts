import { type VerificationAttemptEntity } from './verification-attempt.entity';
import type { UserAccount } from '@/modules/users';
import { type VerificationMethod } from '@auth/shared/verification-method';

export interface RegistrationInput {
  email: string;
  password: string;
}

export interface RegistrationCodeInput {
  attemptId: string;
  code: string;
}

export interface ActiveUserResult {
  id: string;
  email: string;
  status: 'active';
}

export interface ConfirmationPendingResult {
  confirmationRequired: true;
  method: VerificationMethod;
  attemptId: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

export type RegistrationResult = ActiveUserResult | ConfirmationPendingResult;

export function isConfirmationPending(
  result: RegistrationResult,
): result is ConfirmationPendingResult {
  return 'confirmationRequired' in result;
}

export function toActiveUserResult(user: UserAccount): ActiveUserResult {
  return { id: user.id, email: user.email, status: 'active' };
}

export function toConfirmationPendingResult(
  attempt: VerificationAttemptEntity,
  policy: { ttlSec: number; resendCooldownSec: number },
): ConfirmationPendingResult {
  return {
    confirmationRequired: true,
    method: attempt.method,
    attemptId: attempt.id,
    expiresInSeconds: policy.ttlSec,
    resendAfterSeconds: policy.resendCooldownSec,
  };
}
