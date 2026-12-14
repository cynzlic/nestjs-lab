import type { IssuedTokenPair } from '@auth/application/ports/auth-token.port';
import type { LoginChallengeEntity } from '@auth/domain/entities/login-challenge.entity';
import type { VerificationMethod } from '@auth/domain/entities/verification-attempt.entity';

export interface LoginChallengeResult {
  confirmationRequired: true;
  method: VerificationMethod;
  attemptId: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

export type LoginResult =
  | { kind: 'session'; tokens: IssuedTokenPair }
  | { kind: 'challenge'; challenge: LoginChallengeResult };

export function toLoginChallengeResult(
  challenge: LoginChallengeEntity,
  policy: { ttlSec: number; resendCooldownSec: number },
): LoginChallengeResult {
  return {
    confirmationRequired: true,
    method: challenge.method,
    attemptId: challenge.id,
    expiresInSeconds: policy.ttlSec,
    resendAfterSeconds: policy.resendCooldownSec,
  };
}
