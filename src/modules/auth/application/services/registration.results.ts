import type {
  VerificationAttemptEntity,
  VerificationMethod,
} from '@auth/domain/entities/verification-attempt.entity';
import type { UserEntity } from '@auth/domain/entities/user.entity';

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

export function toActiveUserResult(user: UserEntity): ActiveUserResult {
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
