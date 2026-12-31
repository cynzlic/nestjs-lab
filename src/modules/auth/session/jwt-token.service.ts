import { Injectable } from '@nestjs/common';
import {
  JsonWebTokenError,
  NotBeforeError,
  TokenExpiredError,
  sign,
  verify,
  type JwtPayload,
} from 'jsonwebtoken';
import { ConfigService } from '@/core/config/config.service';
import {
  ALLOWED_JWT_CLAIMS,
  JWT_ALGORITHM,
  JWT_CLOCK_SKEW_SEC,
  SESSION_FAILURE_CATEGORIES,
  TOKEN_TTL_SEC,
  TOKEN_USES,
  type SessionTokenClaims,
  type TokenFailureCategory,
  type TokenUse,
} from './session.constants';
import {
  ServiceUnavailableError,
  UNAVAILABLE_DEPENDENCIES,
} from '@auth/shared/auth.errors';

export interface IssuedTokenPair {
  accessToken: string;
  refreshToken: string;
}

export type TokenVerification =
  | { ok: true; userId: string }
  | { ok: false; category: TokenFailureCategory };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const SIGNATURE_ERROR_PREFIXES = [
  'invalid signature',
  'invalid algorithm',
  'jwt signature is required',
] as const;
const CLAIM_ERROR_PREFIXES = ['jwt issuer invalid', 'jwt audience invalid'];

function fail(category: TokenFailureCategory): TokenVerification {
  return { ok: false, category };
}

function toEpochSeconds(now: Date): number {
  return Math.floor(now.getTime() / 1000);
}

function categorize(error: unknown): TokenFailureCategory {
  if (error instanceof TokenExpiredError) {
    return SESSION_FAILURE_CATEGORIES.EXPIRED;
  }
  if (error instanceof NotBeforeError) {
    return SESSION_FAILURE_CATEGORIES.CLAIMS;
  }
  if (!(error instanceof JsonWebTokenError)) {
    return SESSION_FAILURE_CATEGORIES.MALFORMED;
  }
  const { message } = error;
  if (SIGNATURE_ERROR_PREFIXES.some((prefix) => message.startsWith(prefix))) {
    return SESSION_FAILURE_CATEGORIES.SIGNATURE;
  }
  if (CLAIM_ERROR_PREFIXES.some((prefix) => message.startsWith(prefix))) {
    return SESSION_FAILURE_CATEGORIES.CLAIMS;
  }
  return SESSION_FAILURE_CATEGORIES.MALFORMED;
}

function hasOnlyAllowedClaims(
  payload: JwtPayload,
): payload is JwtPayload & SessionTokenClaims {
  const keys = Object.keys(payload);
  const allowed: readonly string[] = ALLOWED_JWT_CLAIMS;
  return (
    keys.length === ALLOWED_JWT_CLAIMS.length &&
    keys.every((key) => allowed.includes(key)) &&
    typeof payload.sub === 'string' &&
    UUID.test(payload.sub) &&
    Number.isSafeInteger(payload.iat) &&
    Number.isSafeInteger(payload.exp)
  );
}

@Injectable()
export class JwtTokenService {
  private readonly keys: Readonly<Record<TokenUse, string>>;
  private readonly issuer: string;
  private readonly audience: string;

  constructor(config: ConfigService) {
    this.keys = {
      [TOKEN_USES.ACCESS]: config.get('JWT_ACCESS_SECRET'),
      [TOKEN_USES.REFRESH]: config.get('JWT_REFRESH_SECRET'),
    };
    this.issuer = config.get('JWT_ISSUER');
    this.audience = config.get('JWT_AUDIENCE');
  }

  issuePair(userId: string, now: Date = new Date()): IssuedTokenPair {
    try {
      return {
        accessToken: this.sign(userId, TOKEN_USES.ACCESS, now),
        refreshToken: this.sign(userId, TOKEN_USES.REFRESH, now),
      };
    } catch {
      throw new ServiceUnavailableError(UNAVAILABLE_DEPENDENCIES.TOKEN_SIGNING);
    }
  }

  verify(
    token: string | undefined,
    use: TokenUse,
    now: Date = new Date(),
  ): TokenVerification {
    if (token === undefined || token.length === 0) {
      return fail(SESSION_FAILURE_CATEGORIES.MISSING);
    }

    let payload: string | JwtPayload;
    try {
      payload = verify(token, this.keys[use], {
        algorithms: [JWT_ALGORITHM],
        issuer: this.issuer,
        audience: this.audience,
        clockTolerance: JWT_CLOCK_SKEW_SEC,
        clockTimestamp: toEpochSeconds(now),
      });
    } catch (error) {
      return fail(categorize(error));
    }

    if (typeof payload === 'string' || !hasOnlyAllowedClaims(payload)) {
      return fail(SESSION_FAILURE_CATEGORIES.CLAIMS);
    }
    if (payload.token_use !== use) {
      return fail(SESSION_FAILURE_CATEGORIES.TOKEN_USE);
    }
    if (payload.iat > toEpochSeconds(now) + JWT_CLOCK_SKEW_SEC) {
      return fail(SESSION_FAILURE_CATEGORIES.CLAIMS);
    }
    return { ok: true, userId: payload.sub };
  }

  private sign(userId: string, use: TokenUse, now: Date): string {
    return sign(
      { sub: userId, token_use: use, iat: toEpochSeconds(now) },
      this.keys[use],
      {
        algorithm: JWT_ALGORITHM,
        expiresIn: TOKEN_TTL_SEC[use],
        issuer: this.issuer,
        audience: this.audience,
      },
    );
  }
}
