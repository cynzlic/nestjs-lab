import { buildCorsOptions } from '@/core/http/cors.options';
import {
  type AuthHttpHarness,
  PASSWORD,
  TRUSTED_ORIGIN,
  cookieValue,
  createAuthHttpHarness,
} from '../auth/auth-http.harness';

describe('CORS with credentials (integration)', () => {
  let h: AuthHttpHarness;

  beforeEach(async () => {
    h = await createAuthHttpHarness(
      {},
      { cors: buildCorsOptions({ trustedOrigins: TRUSTED_ORIGIN }) },
    );
  });

  afterEach(async () => {
    await h.close();
  });

  const preflight = (origin: string) =>
    h.app.inject({
      method: 'OPTIONS',
      url: '/auth/me',
      headers: {
        origin,
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'x-csrf-protection',
      },
    });

  it('answers a trusted preflight without an access_token and echoes the exact origin', async () => {
    const res = await preflight(TRUSTED_ORIGIN);

    expect(res.statusCode).toBe(204);
    expect(res.headers['access-control-allow-origin']).toBe(TRUSTED_ORIGIN);
    expect(res.headers['access-control-allow-credentials']).toBe('true');
    expect(String(res.headers['access-control-allow-headers'])).toMatch(
      /X-CSRF-Protection/i,
    );
  });

  it('gives an untrusted origin no CORS grant', async () => {
    const res = await preflight('https://evil.example');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('never answers with a wildcard origin', async () => {
    const res = await h.get('/auth/me', {
      headers: { origin: TRUSTED_ORIGIN },
    });
    expect(res.headers['access-control-allow-origin']).not.toBe('*');
    expect(res.headers.vary).toMatch(/Origin/i);
  });

  it('still enforces the authorization chain on the actual request', async () => {
    const res = await h.get('/auth/me', {
      headers: { origin: TRUSTED_ORIGIN },
    });
    expect(res.statusCode).toBe(401);
    expect(res.headers['access-control-allow-origin']).toBe(TRUSTED_ORIGIN);
  });

  it('issues host-only HttpOnly Secure SameSite=Strict access cookies', async () => {
    await h.seedUser('alice@example.com');
    const res = await h.post('/auth/login', {
      body: { email: 'alice@example.com', password: PASSWORD },
    });
    expect(cookieValue(res, 'access_token')).toBeDefined();
    const header = ([] as string[])
      .concat(res.headers['set-cookie'] ?? [])
      .find((cookie) => cookie.startsWith('access_token='));
    expect(header).toMatch(/HttpOnly/);
    expect(header).toMatch(/Secure/);
    expect(header).toMatch(/SameSite=Strict/);
    expect(header).toMatch(/Path=\//);
    expect(header).not.toMatch(/Domain=/i);
  });
});
