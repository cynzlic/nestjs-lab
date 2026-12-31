import { sign } from 'jsonwebtoken';
import { USER_STATUSES } from '@/modules/users';
import { UserEntity } from '@/modules/users/user.entity';
import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import {
  type AuthHttpHarness,
  PASSWORD,
  TRUSTED_ORIGIN,
  cookieValue,
  createAuthHttpHarness,
  setCookieHeaders,
} from './auth-http.harness';

interface Session {
  access: string;
  refresh: string;
}

describe('Session lifecycle (integration)', () => {
  let h: AuthHttpHarness;
  let userId: string;

  const startSession = async (): Promise<Session> => {
    const res = await h.post('/auth/login', {
      body: { email: 'alice@example.com', password: PASSWORD },
    });
    expect(res.statusCode).toBe(204);
    return {
      access: cookieValue(res, 'access_token') ?? '',
      refresh: cookieValue(res, 'refresh_token') ?? '',
    };
  };

  const refresh = (cookies: Record<string, string> = {}, ip?: string) =>
    h.post('/auth/refresh', { cookies, ip });

  const me = (access?: string) =>
    h.get('/auth/me', {
      cookies: access === undefined ? {} : { access_token: access },
    });

  const forge = (
    claims: Record<string, unknown>,
    key: string = TEST_AUTH_ENV.JWT_ACCESS_SECRET,
  ) => {
    const now = Math.floor(Date.now() / 1000);
    return sign(
      {
        sub: userId,
        iss: TEST_AUTH_ENV.JWT_ISSUER,
        aud: TEST_AUTH_ENV.JWT_AUDIENCE,
        iat: now,
        exp: now + 900,
        token_use: 'access',
        ...claims,
      },
      key,
      { algorithm: 'HS256' },
    );
  };

  afterEach(async () => {
    await h.close();
  });

  describe('with default cookie policy', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness();
      userId = await h.seedUser('alice@example.com');
    });

    describe('POST /auth/refresh', () => {
      it('rotates the pair from the refresh cookie only', async () => {
        const session = await startSession();

        const res = await refresh({ refresh_token: session.refresh });

        expect(res.statusCode).toBe(204);
        expect(res.body).toBe('');
        expect(
          setCookieHeaders(res)
            .map((c) => c.split('=')[0])
            .sort(),
        ).toEqual(['access_token', 'refresh_token']);
        expect(h.logs.events()).toContain('auth.refresh.succeeded');
      });

      it('keeps earlier refresh tokens valid until they expire (no denylist)', async () => {
        const session = await startSession();
        await refresh({ refresh_token: session.refresh });

        const again = await refresh({ refresh_token: session.refresh });

        expect(again.statusCode).toBe(204);
      });

      it('ignores a refresh token sent in the body or Authorization header', async () => {
        const session = await startSession();

        const res = await h.post('/auth/refresh', {
          body: { refresh_token: session.refresh },
          headers: { authorization: `Bearer ${session.refresh}` },
        });

        expect(res.statusCode).toBe(401);
        expect(res.json()).toEqual({
          code: 'invalid_session',
          message: expect.any(String) as string,
        });
      });

      it.each([
        ['missing cookie', () => ({})],
        ['malformed token', () => ({ refresh_token: 'not.a.jwt' })],
        [
          'access token used as refresh',
          (s: Session) => ({ refresh_token: s.access }),
        ],
        [
          'token signed with the access key',
          () => ({ refresh_token: forge({ token_use: 'refresh' }) }),
        ],
        [
          'expired refresh token',
          () => ({
            refresh_token: forge(
              { token_use: 'refresh', iat: 1_700_000_000, exp: 1_700_000_100 },
              TEST_AUTH_ENV.JWT_REFRESH_SECRET,
            ),
          }),
        ],
      ])(
        'returns a generic 401 invalid_session for %s',
        async (_label, build) => {
          const session = await startSession();

          const res = await refresh(build(session));

          expect(res.statusCode).toBe(401);
          expect(res.json()).toMatchObject({ code: 'invalid_session' });
          expect(setCookieHeaders(res)).toEqual([]);
          expect(h.logs.events()).toContain('auth.refresh.failed');
        },
      );

      it.each([
        USER_STATUSES.PENDING,
        USER_STATUSES.BLOCKED,
        USER_STATUSES.DELETING,
        USER_STATUSES.DELETED,
      ])('rejects refresh for a %s user', async (status) => {
        const session = await startSession();
        await h.db.getRepository(UserEntity).update({ id: userId }, { status });

        const res = await refresh({ refresh_token: session.refresh });

        expect(res.statusCode).toBe(401);
        expect(res.json()).toMatchObject({ code: 'invalid_session' });
      });

      it('rejects a cross-origin refresh without the CSRF header', async () => {
        const session = await startSession();

        const res = await h.post('/auth/refresh', {
          cookies: { refresh_token: session.refresh },
          headers: { origin: TRUSTED_ORIGIN },
        });

        expect(res.statusCode).toBe(403);
        expect(res.json()).toMatchObject({ code: 'csrf_rejected' });
        expect(h.logs.events()).toContain('auth.csrf.rejected');
      });

      it('limits refresh to 30 requests per minute per IP', async () => {
        const statuses: number[] = [];
        for (let i = 0; i < 31; i += 1) {
          statuses.push((await refresh({}, '192.0.2.80')).statusCode);
        }

        expect(statuses.slice(0, 30).every((s) => s === 401)).toBe(true);
        expect(statuses[30]).toBe(429);
      });

      it('returns 503 without cookies when the database is unavailable', async () => {
        const session = await startSession();
        h.db.failNext(
          Object.assign(new Error('Connection terminated'), {
            code: 'ECONNRESET',
          }),
        );

        const res = await refresh({ refresh_token: session.refresh });

        expect(res.statusCode).toBe(503);
        expect(setCookieHeaders(res)).toEqual([]);
      });
    });

    describe('POST /auth/logout', () => {
      it('clears both cookies with matching attributes, without tokens or DB writes', async () => {
        const transactionsBefore = h.db.transactionCount;
        const usersBefore = JSON.stringify(h.db.all(UserEntity));

        const res = await h.post('/auth/logout');

        expect(res.statusCode).toBe(204);
        const cookies = setCookieHeaders(res);
        const access = cookies.find((c) => c.startsWith('access_token='));
        const refreshCookie = cookies.find((c) =>
          c.startsWith('refresh_token='),
        );
        expect(access).toMatch(/Path=\/(;|$)/);
        expect(refreshCookie).toMatch(/Path=\/auth\/refresh/);
        for (const cookie of cookies) {
          expect(cookie).toMatch(/Max-Age=0/);
          expect(cookie).toMatch(/Expires=Thu, 01 Jan 1970/);
          expect(cookie).toMatch(/HttpOnly/);
          expect(cookie).toMatch(/Secure/);
          expect(cookie).toMatch(/SameSite=Strict/);
        }
        expect(h.db.transactionCount).toBe(transactionsBefore);
        expect(JSON.stringify(h.db.all(UserEntity))).toBe(usersBefore);
        expect(h.logs.events()).toContain('auth.logout');
      });

      it('is idempotent and accepts invalid tokens', async () => {
        const first = await h.post('/auth/logout', {
          cookies: { access_token: 'garbage' },
        });
        const second = await h.post('/auth/logout');

        expect([first.statusCode, second.statusCode]).toEqual([204, 204]);
      });

      it('still enforces CSRF', async () => {
        const res = await h.post('/auth/logout', {
          headers: { origin: 'https://evil.example' },
        });

        expect(res.statusCode).toBe(403);
      });
    });

    describe('access middleware (GET /auth/me)', () => {
      it('passes only the verified userId and resolves roles from the database', async () => {
        const session = await startSession();

        const res = await me(session.access);

        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({
          id: userId,
          email: 'alice@example.com',
          roles: ['user'],
        });
      });

      it('returns 403 when the user holds no role assignment in the database', async () => {
        await h.seedUser('norole@example.com', USER_STATUSES.ACTIVE, false);
        const login = await h.post('/auth/login', {
          body: { email: 'norole@example.com', password: PASSWORD },
        });

        const res = await me(cookieValue(login, 'access_token'));

        expect(res.statusCode).toBe(403);
        expect(res.json()).toMatchObject({ code: 'forbidden' });
      });

      it.each([
        ['missing token', () => undefined],
        ['garbage token', () => 'garbage'],
        ['refresh token as access', (s: Session) => s.refresh],
        ['wrong signature', () => forge({}, 'x'.repeat(48))],
        ['wrong issuer', () => forge({ iss: 'https://evil.example' })],
        ['wrong audience', () => forge({ aud: 'other-api' })],
        ['forbidden extra claim', () => forge({ roles: ['admin'] })],
        ['jti claim', () => forge({ jti: 'abc' })],
        [
          'expired beyond skew',
          () =>
            forge({
              iat: Math.floor(Date.now() / 1000) - 1000,
              exp: Math.floor(Date.now() / 1000) - 31,
            }),
        ],
        [
          'HS512 algorithm',
          () =>
            sign(
              { sub: userId, token_use: 'access' },
              TEST_AUTH_ENV.JWT_ACCESS_SECRET,
              {
                algorithm: 'HS512',
                issuer: TEST_AUTH_ENV.JWT_ISSUER,
                audience: TEST_AUTH_ENV.JWT_AUDIENCE,
                expiresIn: 900,
              },
            ),
        ],
      ])('returns 401 invalid_session for %s', async (_label, build) => {
        const session = await startSession();

        const res = await me(build(session));

        expect(res.statusCode).toBe(401);
        expect(res.json()).toMatchObject({ code: 'invalid_session' });
        expect(h.logs.events()).toContain('auth.access.denied');
      });

      it('accepts a token that expired within the 30s clock skew', async () => {
        const now = Math.floor(Date.now() / 1000);

        const res = await me(forge({ iat: now - 920, exp: now - 20 }));

        expect(res.statusCode).toBe(200);
      });

      it('rejects a valid token for a user that became inactive', async () => {
        const session = await startSession();
        await h.db
          .getRepository(UserEntity)
          .update({ id: userId }, { status: USER_STATUSES.BLOCKED });

        const res = await me(session.access);

        expect(res.statusCode).toBe(401);
        expect(res.json()).toMatchObject({ code: 'invalid_session' });
      });

      it('never logs JWTs or cookies', async () => {
        const session = await startSession();
        await me(session.access);
        await refresh({ refresh_token: session.refresh });
        await me('garbage');

        const logged = h.logs.lines.join('\n');
        expect(logged).not.toContain(session.access);
        expect(logged).not.toContain(session.refresh);
        expect(logged).not.toContain('alice@example.com');
      });
    });
  });

  describe('with cross-site cookie policy', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({ AUTH_COOKIE_SAME_SITE: 'none' });
      userId = await h.seedUser('alice@example.com');
    });

    it('issues SameSite=None; Secure cookies', async () => {
      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
        headers: { origin: TRUSTED_ORIGIN, 'x-csrf-protection': '1' },
      });

      expect(res.statusCode).toBe(204);
      for (const cookie of setCookieHeaders(res)) {
        expect(cookie).toMatch(/SameSite=None/);
        expect(cookie).toMatch(/Secure/);
      }
    });
  });
});
