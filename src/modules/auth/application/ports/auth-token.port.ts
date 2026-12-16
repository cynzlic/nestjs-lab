import type {
  TokenFailureCategory,
  TokenUse,
} from '@auth/domain/policies/session.policy';

export const AUTH_TOKEN_PORT = Symbol('AUTH_TOKEN_PORT');

export interface IssuedTokenPair {
  accessToken: string;
  refreshToken: string;
}

export type TokenVerification =
  | { ok: true; userId: string }
  | { ok: false; category: TokenFailureCategory };

export interface AuthTokenPort {
  issuePair(userId: string, now?: Date): IssuedTokenPair;
  verify(
    token: string | undefined,
    use: TokenUse,
    now?: Date,
  ): TokenVerification;
}
