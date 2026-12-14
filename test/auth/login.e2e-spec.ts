import {
  AUTH_TOKEN_PORT,
  type AuthTokenPort,
} from '@auth/application/ports/auth-token.port';
import {
  ServiceUnavailableError,
  UNAVAILABLE_DEPENDENCIES,
} from '@auth/domain/errors/auth.errors';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import {
  type AuthHttpHarness,
  PASSWORD,
  TRUSTED_ORIGIN,
  cookieValue,
  createAuthHttpHarness,
  setCookieHeaders,
} from './auth-http.harness';

describe('POST /auth/login (integration)', () => {
  let h: AuthHttpHarness;

  beforeEach(async () => {
    h = await createAuthHttpHarness();
  });

  afterEach(async () => {
    await h.close();
  });

  const login = (email: string, password = PASSWORD, ip?: string) =>
    h.post('/auth/login', { body: { email, password }, ip });

  describe('direct login (email confirmation disabled)', () => {
    it('returns 204 with both session cookies and no body', async () => {
      await h.seedUser('alice@example.com');

      const res = await login('  Alice@Example.COM ');

      expect(res.statusCode).toBe(204);
      expect(res.body).toBe('');
      const cookies = setCookieHeaders(res);
      expect(cookies).toHaveLength(2);
      const access = cookies.find((c) => c.startsWith('access_token='));
      const refresh = cookies.find((c) => c.startsWith('refresh_token='));
      expect(access).toMatch(/; Max-Age=900/);
      expect(access).toMatch(/; Path=\/(;|$)/);
      expect(refresh).toMatch(/; Max-Age=2592000/);
      expect(refresh).toMatch(/; Path=\/auth\/refresh/);
      for (const cookie of cookies) {
        expect(cookie).toMatch(/; HttpOnly/);
        expect(cookie).toMatch(/; Secure/);
        expect(cookie).toMatch(/; SameSite=Strict/);
        expect(cookie).not.toMatch(/Domain=/i);
      }
    });

    it('issues HS256 JWTs carrying only the allowed claims', async () => {
      const userId = await h.seedUser('alice@example.com');

      const res = await login('alice@example.com');
      const token = cookieValue(res, 'access_token') ?? '';
      const [header, payload] = token
        .split('.')
        .slice(0, 2)
        .map(
          (part) =>
            JSON.parse(Buffer.from(part, 'base64url').toString()) as Record<
              string,
              unknown
            >,
        );

      expect(header.alg).toBe('HS256');
      expect(Object.keys(payload).sort()).toEqual(
        ['aud', 'exp', 'iat', 'iss', 'sub', 'token_use'].sort(),
      );
      expect(payload.sub).toBe(userId);
      expect(payload.token_use).toBe('access');
      expect(Number(payload.exp) - Number(payload.iat)).toBe(900);
    });

    it('preserves password edge whitespace', async () => {
      await h.seedUser('alice@example.com');

      const res = await login('alice@example.com', PASSWORD.trim());

      expect(res.statusCode).toBe(401);
    });
  });

  describe('neutral 401 invalid_credentials', () => {
    const neutral = { code: 'invalid_credentials' };

    const cases: Array<[string, UserStatus | null, string]> = [
      ['unknown email', null, PASSWORD],
      ['wrong password', USER_STATUSES.ACTIVE, 'Wrong password 1'],
      ['status pending', USER_STATUSES.PENDING, PASSWORD],
      ['status blocked', USER_STATUSES.BLOCKED, PASSWORD],
      ['status deleting', USER_STATUSES.DELETING, PASSWORD],
      ['status deleted', USER_STATUSES.DELETED, PASSWORD],
    ];

    it.each(cases)(
      'responds identically for %s and sets no cookies',
      async (_label, status, password) => {
        if (status !== null) {
          await h.seedUser('alice@example.com', status);
        }

        const res = await login('alice@example.com', password);

        expect(res.statusCode).toBe(401);
        const body = res.json<Record<string, unknown>>();
        expect(body).toMatchObject(neutral);
        expect(Object.keys(body).sort()).toEqual(['code', 'message']);
        expect(setCookieHeaders(res)).toEqual([]);
      },
    );

    it('uses one message for every failure reason', async () => {
      await h.seedUser('alice@example.com');
      await h.seedUser('bob@example.com', USER_STATUSES.BLOCKED);

      const bodies = await Promise.all([
        login('ghost@example.com', PASSWORD, '198.51.100.1'),
        login('alice@example.com', 'Wrong password 1', '198.51.100.2'),
        login('bob@example.com', PASSWORD, '198.51.100.3'),
      ]);

      expect(new Set(bodies.map((r) => r.body)).size).toBe(1);
    });
  });

  describe('payload validation (400)', () => {
    it.each([
      ['missing email', { password: PASSWORD }],
      ['malformed email', { email: 'not-an-email', password: PASSWORD }],
      ['missing password', { email: 'alice@example.com' }],
      [
        'overlong password',
        { email: 'alice@example.com', password: 'a1'.repeat(65) },
      ],
    ])('rejects %s', async (_label, body) => {
      const res = await h.post('/auth/login', { body });

      expect(res.statusCode).toBe(400);
      expect(res.body).not.toContain(PASSWORD);
    });
  });

  describe('CSRF / Origin', () => {
    it('rejects an untrusted origin with 403 csrf_rejected', async () => {
      await h.seedUser('alice@example.com');

      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
        headers: { origin: 'https://evil.example', 'x-csrf-protection': '1' },
      });

      expect(res.statusCode).toBe(403);
      expect(res.json()).toMatchObject({ code: 'csrf_rejected' });
      expect(setCookieHeaders(res)).toEqual([]);
    });

    it('rejects a trusted cross-origin request without X-CSRF-Protection', async () => {
      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
        headers: { origin: TRUSTED_ORIGIN },
      });

      expect(res.statusCode).toBe(403);
      expect(res.json()).toMatchObject({ code: 'csrf_rejected' });
    });

    it('accepts a trusted cross-origin request with X-CSRF-Protection: 1', async () => {
      await h.seedUser('alice@example.com');

      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
        headers: { origin: TRUSTED_ORIGIN, 'x-csrf-protection': '1' },
      });

      expect(res.statusCode).toBe(204);
    });

    it('rejects a cross-site request without Origin', async () => {
      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
        headers: { origin: '', 'sec-fetch-site': 'cross-site' },
      });

      expect(res.statusCode).toBe(403);
    });
  });

  describe('rate limits', () => {
    it('allows 30 requests per minute per IP and answers the 31st with 429', async () => {
      const statuses: number[] = [];
      for (let i = 0; i < 31; i += 1) {
        const res = await h.post('/auth/login', { body: {}, ip: '192.0.2.50' });
        statuses.push(res.statusCode);
      }

      expect(statuses.slice(0, 30).every((s) => s === 400)).toBe(true);
      expect(statuses[30]).toBe(429);
      const other = await h.post('/auth/login', { body: {}, ip: '192.0.2.51' });
      expect(other.statusCode).toBe(400);
      expect(h.logs.events()).toContain('auth.rate_limited');
    });

    it('blocks the (email, IP) pair after 5 failed checks, even with the right password', async () => {
      await h.seedUser('alice@example.com');
      for (let i = 0; i < 5; i += 1) {
        const res = await login(
          'alice@example.com',
          'Wrong password 1',
          '192.0.2.60',
        );
        expect(res.statusCode).toBe(401);
      }

      const blocked = await login('alice@example.com', PASSWORD, '192.0.2.60');

      expect(blocked.statusCode).toBe(429);
      expect(blocked.json()).toMatchObject({ code: 'rate_limited' });
      expect(Number(blocked.headers['retry-after'])).toBeGreaterThan(0);
      expect(
        (await login('alice@example.com', PASSWORD, '192.0.2.61')).statusCode,
      ).toBe(204);
    });
  });

  describe('dependency failures', () => {
    it('returns 503 when the database is unavailable', async () => {
      h.db.failNext(
        Object.assign(new Error('connect ECONNREFUSED'), {
          code: 'ECONNREFUSED',
        }),
      );

      const res = await login('alice@example.com');

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'service_unavailable' });
      expect(setCookieHeaders(res)).toEqual([]);
    });

    it('returns 503 without Set-Cookie when token signing fails', async () => {
      await h.seedUser('alice@example.com');
      jest
        .spyOn(h.app.get<AuthTokenPort>(AUTH_TOKEN_PORT), 'issuePair')
        .mockImplementation(() => {
          throw new ServiceUnavailableError(
            UNAVAILABLE_DEPENDENCIES.TOKEN_SIGNING,
          );
        });

      const res = await login('alice@example.com');

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'service_unavailable' });
      expect(setCookieHeaders(res)).toEqual([]);
    });
  });

  describe('audit redaction', () => {
    it('never logs the email, password, hash, or tokens', async () => {
      await h.seedUser('alice@example.com');
      const ok = await login('alice@example.com');
      await login('ghost@example.com');

      const logged = h.logs.lines.join('\n');
      const hash = h.db.all(UserEntity)[0].passwordHash;
      expect(h.logs.events()).toEqual(
        expect.arrayContaining(['auth.login.succeeded', 'auth.login.failed']),
      );
      for (const secret of [
        'alice@example.com',
        'ghost@example.com',
        PASSWORD,
        hash,
        cookieValue(ok, 'access_token') ?? '<missing>',
        cookieValue(ok, 'refresh_token') ?? '<missing>',
      ]) {
        expect(logged).not.toContain(secret);
      }
    });
  });
});
