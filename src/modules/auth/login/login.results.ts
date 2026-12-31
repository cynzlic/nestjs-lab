import type { LoginChallengeEntity } from './login-challenge.entity';
import { type VerificationMethod } from '@auth/shared/verification-method';
import { type IssuedTokenPair } from '@auth/session/jwt-token.service';

export interface LoginInput {
  email: string;
  password: string;
  ip?: string;
}

export interface ResendLoginChallengeInput {
  attemptId: string;
  ip?: string;
}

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
