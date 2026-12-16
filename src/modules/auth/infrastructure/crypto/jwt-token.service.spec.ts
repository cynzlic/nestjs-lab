import { sign, decode } from 'jsonwebtoken';
import { makeConfig, TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import { ServiceUnavailableError } from '@auth/domain/errors/auth.errors';
import { JwtTokenService } from './jwt-token.service';

const USER_ID = '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b';
const NOW = new Date('2026-12-11T12:00:00Z');
const NOW_SEC = Math.floor(NOW.getTime() / 1000);

const service = new JwtTokenService(makeConfig());

function at(offsetSec: number): Date {
  return new Date(NOW.getTime() + offsetSec * 1000);
}

function forge(
  claims: Record<string, unknown>,
  key: string = TEST_AUTH_ENV.JWT_ACCESS_SECRET,
): string {
  return sign(claims, key, { algorithm: 'HS256' });
}

const validAccessClaims = {
  sub: USER_ID,
  iss: TEST_AUTH_ENV.JWT_ISSUER,
  aud: TEST_AUTH_ENV.JWT_AUDIENCE,
  iat: NOW_SEC,
  exp: NOW_SEC + 900,
  token_use: 'access',
};

describe('JwtTokenService', () => {
  describe('issuePair', () => {
    const pair = service.issuePair(USER_ID, NOW);

    it('signs HS256 tokens carrying only the allowed claims', () => {
      for (const token of [pair.accessToken, pair.refreshToken]) {
        const decoded = decode(token, { complete: true });
        expect(decoded?.header).toEqual({ alg: 'HS256', typ: 'JWT' });
        expect(Object.keys(decoded?.payload as object).sort()).toEqual(
          ['aud', 'exp', 'iat', 'iss', 'sub', 'token_use'].sort(),
        );
      }
    });

    it('gives the access token a 15-minute lifetime', () => {
      expect(decode(pair.accessToken)).toEqual({
        sub: USER_ID,
        iss: TEST_AUTH_ENV.JWT_ISSUER,
        aud: TEST_AUTH_ENV.JWT_AUDIENCE,
        iat: NOW_SEC,
        exp: NOW_SEC + 900,
        token_use: 'access',
      });
    });

    it('gives the refresh token a 30-day lifetime', () => {
      expect(decode(pair.refreshToken)).toMatchObject({
        iat: NOW_SEC,
        exp: NOW_SEC + 2_592_000,
        token_use: 'refresh',
      });
    });

    it('maps a signing failure to ServiceUnavailableError', () => {
      const broken = new JwtTokenService(
        makeConfig({ JWT_ACCESS_SECRET: undefined }),
      );
      expect(() => broken.issuePair(USER_ID, NOW)).toThrow(
        ServiceUnavailableError,
      );
    });
  });

  describe('verify', () => {
    const pair = service.issuePair(USER_ID, NOW);

    it('accepts a fresh access and refresh token for their own use', () => {
      expect(service.verify(pair.accessToken, 'access', NOW)).toEqual({
        ok: true,
        userId: USER_ID,
      });
      expect(service.verify(pair.refreshToken, 'refresh', NOW)).toEqual({
        ok: true,
        userId: USER_ID,
      });
    });

    it.each([undefined, ''])('reports %p as missing', (token) => {
      expect(service.verify(token, 'access', NOW)).toEqual({
        ok: false,
        category: 'missing',
      });
    });

    it.each(['abc', 'a.b', 'not.a.jwt', '!!.@@.##'])(
      'reports %p as malformed',
      (token) => {
        expect(service.verify(token, 'access', NOW)).toEqual({
          ok: false,
          category: 'malformed',
        });
      },
    );

    it('rejects a refresh token presented as access (separate keys)', () => {
      expect(service.verify(pair.refreshToken, 'access', NOW)).toEqual({
        ok: false,
        category: 'signature',
      });
    });

    it('rejects a token signed with the wrong key', () => {
      const token = forge(
        validAccessClaims,
        'x'.repeat(16) + 'Yz0123456789abcdef',
      );
      expect(service.verify(token, 'access', NOW).ok).toBe(false);
      expect(service.verify(token, 'access', NOW)).toEqual({
        ok: false,
        category: 'signature',
      });
    });

    it('rejects alg=none tokens', () => {
      const header = Buffer.from(
        JSON.stringify({ alg: 'none', typ: 'JWT' }),
      ).toString('base64url');
      const payload = Buffer.from(JSON.stringify(validAccessClaims)).toString(
        'base64url',
      );
      expect(service.verify(`${header}.${payload}.`, 'access', NOW)).toEqual({
        ok: false,
        category: 'signature',
      });
    });

    it('rejects HS512 even with the right key (algorithm pinned to HS256)', () => {
      const token = sign(validAccessClaims, TEST_AUTH_ENV.JWT_ACCESS_SECRET, {
        algorithm: 'HS512',
      });
      expect(service.verify(token, 'access', NOW)).toEqual({
        ok: false,
        category: 'signature',
      });
    });

    it('rejects a tampered payload', () => {
      const [header, , signature] = pair.accessToken.split('.');
      const payload = Buffer.from(
        JSON.stringify({
          ...validAccessClaims,
          sub: USER_ID.replace('6', '7'),
        }),
      ).toString('base64url');
      expect(
        service.verify(`${header}.${payload}.${signature}`, 'access', NOW),
      ).toEqual({ ok: false, category: 'signature' });
    });

    it.each([
      ['wrong issuer', { iss: 'https://evil.example' }],
      ['wrong audience', { aud: 'other-api' }],
      ['extra jti claim', { jti: 'abc' }],
      ['roles claim', { roles: ['admin'] }],
      ['email claim', { email: 'user@example.com' }],
      ['non-uuid subject', { sub: 'admin' }],
    ])('rejects a token with %s as claims', (_label, override) => {
      const token = forge({ ...validAccessClaims, ...override });
      expect(service.verify(token, 'access', NOW)).toEqual({
        ok: false,
        category: 'claims',
      });
    });

    it('rejects a token without exp as claims', () => {
      const claims: Record<string, unknown> = { ...validAccessClaims };
      delete claims.exp;
      expect(service.verify(forge(claims), 'access', NOW)).toEqual({
        ok: false,
        category: 'claims',
      });
    });

    it('rejects a mismatched token_use signed with the right key', () => {
      const token = forge({ ...validAccessClaims, token_use: 'refresh' });
      expect(service.verify(token, 'access', NOW)).toEqual({
        ok: false,
        category: 'token_use',
      });
    });

    it('tolerates up to 30 seconds of clock skew after exp', () => {
      expect(service.verify(pair.accessToken, 'access', at(900 + 29)).ok).toBe(
        true,
      );
      expect(service.verify(pair.accessToken, 'access', at(900 + 30))).toEqual({
        ok: false,
        category: 'expired',
      });
    });

    it('accepts iat up to 30 seconds in the future, not more', () => {
      expect(service.verify(pair.accessToken, 'access', at(-30)).ok).toBe(true);
      expect(service.verify(pair.accessToken, 'access', at(-31))).toEqual({
        ok: false,
        category: 'claims',
      });
    });

    it('rejects a not-yet-valid (nbf) token as claims', () => {
      const token = forge({ ...validAccessClaims, nbf: NOW_SEC + 3600 });
      expect(service.verify(token, 'access', NOW)).toEqual({
        ok: false,
        category: 'claims',
      });
    });
  });
});
