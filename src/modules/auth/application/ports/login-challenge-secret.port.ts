import type { VerificationMethod } from '@auth/domain/entities/verification-attempt.entity';

export const LOGIN_CHALLENGE_SECRET_PORT = Symbol(
  'LOGIN_CHALLENGE_SECRET_PORT',
);

export interface LoginChallengeSecretPort {
  generate(method: VerificationMethod): string;
  hash(attemptId: string, secret: string): string;
  matches(storedHash: string, attemptId: string, secret: string): boolean;
}
