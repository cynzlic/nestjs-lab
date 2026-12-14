import type { ValueOf } from '@/common/types';

export const TOKEN_USES = {
  ACCESS: 'access',
  REFRESH: 'refresh',
} as const;

export type TokenUse = ValueOf<typeof TOKEN_USES>;

export const ACCESS_TOKEN_TTL_SEC = 900;
export const REFRESH_TOKEN_TTL_SEC = 2_592_000;
export const JWT_CLOCK_SKEW_SEC = 30;
export const JWT_ALGORITHM = 'HS256';

export const TOKEN_TTL_SEC: Readonly<Record<TokenUse, number>> = {
  [TOKEN_USES.ACCESS]: ACCESS_TOKEN_TTL_SEC,
  [TOKEN_USES.REFRESH]: REFRESH_TOKEN_TTL_SEC,
};

export const ALLOWED_JWT_CLAIMS = [
  'sub',
  'iss',
  'aud',
  'iat',
  'exp',
  'token_use',
] as const;

export interface SessionTokenClaims {
  sub: string;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  token_use: TokenUse;
}

export const SESSION_FAILURE_CATEGORIES = {
  MISSING: 'missing',
  MALFORMED: 'malformed',
  SIGNATURE: 'signature',
  EXPIRED: 'expired',
  CLAIMS: 'claims',
  TOKEN_USE: 'token_use',
  USER_INACTIVE: 'user_inactive',
} as const;

export type SessionFailureCategory = ValueOf<typeof SESSION_FAILURE_CATEGORIES>;

export type TokenFailureCategory = Exclude<
  SessionFailureCategory,
  typeof SESSION_FAILURE_CATEGORIES.USER_INACTIVE
>;

export const SESSION_COOKIES = {
  ACCESS: 'access_token',
  REFRESH: 'refresh_token',
} as const;

export const SESSION_COOKIE_PATHS: Readonly<Record<TokenUse, string>> = {
  [TOKEN_USES.ACCESS]: '/',
  [TOKEN_USES.REFRESH]: '/auth/refresh',
};
