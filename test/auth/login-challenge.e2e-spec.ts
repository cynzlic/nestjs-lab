import { LoginChallengeEntity } from '@auth/login/login-challenge.entity';
import { USER_STATUSES } from '@/modules/users';
import { UserEntity } from '@/modules/users/user.entity';
import {
  type AuthHttpHarness,
  PASSWORD,
  createAuthHttpHarness,
  setCookieHeaders,
} from './auth-http.harness';

interface ChallengeBody {
  confirmationRequired: boolean;
  method: string;
  attemptId: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

describe('Login email challenge (integration)', () => {
  let h: AuthHttpHarness;
  let userId: string;

  const startLogin = async () => {
    const res = await h.post('/auth/login', {
      body: { email: 'alice@example.com', password: PASSWORD },
    });
    expect(res.statusCode).toBe(202);
    return res.json<ChallengeBody>();
  };

  const confirmCode = (attemptId: string, code: string) =>
    h.post('/auth/login/confirm', { body: { attemptId, code } });

  const confirmToken = (token: string) =>
    h.post('/auth/login/confirm', { body: { token } });

  const resend = (attemptId: string) =>
    h.post('/auth/login/resend', { body: { attemptId } });

  const challengeRow = (attemptId: string) => {
    const row = h.db.all(LoginChallengeEntity).find((c) => c.id === attemptId);
    if (!row) {
      throw new Error('challenge not persisted');
    }
    return row;
  };

  const ageChallenge = async (attemptId: string, seconds: number) => {
    const { lastSentAt } = challengeRow(attemptId);
    await h.db
      .getRepository(LoginChallengeEntity)
      .update(
        { id: attemptId },
        { lastSentAt: new Date(lastSentAt.getTime() - seconds * 1000) },
      );
  };

  const wrongCode = (code: string) =>
    String((Number(code) + 1) % 1_000_000).padStart(6, '0');

  afterEach(async () => {
    await h.close();
  });

  describe('OTP', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({
        LOGIN_EMAIL_CONFIRMATION_ENABLED: 'true',
        LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp',
      });
      userId = await h.seedUser('alice@example.com');
    });

    it('returns 202 with challenge metadata, no cookies and no secrets', async () => {
      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
      });

      expect(res.statusCode).toBe(202);
      const body = res.json<ChallengeBody>();
      expect(body).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId: expect.any(String) as string,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(setCookieHeaders(res)).toEqual([]);
      expect(h.mail.codes).toHaveLength(1);
      expect(h.mail.codes[0]).toMatch(/^\d{6}$/);
      expect(res.body).not.toContain(h.mail.codes[0]);
      expect(challengeRow(body.attemptId).secretHash).not.toContain(
        h.mail.codes[0],
      );
    });

    it('confirms the right code with 204 and session cookies, then rejects reuse', async () => {
      const { attemptId } = await startLogin();

      const ok = await confirmCode(attemptId, h.mail.codes[0]);

      expect(ok.statusCode).toBe(204);
      expect(
        setCookieHeaders(ok)
          .map((c) => c.split('=')[0])
          .sort(),
      ).toEqual(['access_token', 'refresh_token']);
      expect(challengeRow(attemptId).consumedReason).toBe('confirmed');
      const reused = await confirmCode(attemptId, h.mail.codes[0]);
      expect(reused.statusCode).toBe(400);
    });

    it('exhausts on the 5th wrong code with 400 attempts_exhausted, then answers 429', async () => {
      const { attemptId } = await startLogin();
      const bad = wrongCode(h.mail.codes[0]);

      const statuses: number[] = [];
      for (let i = 0; i < 4; i += 1) {
        statuses.push((await confirmCode(attemptId, bad)).statusCode);
      }
      const fifth = await confirmCode(attemptId, bad);
      const after = await confirmCode(attemptId, h.mail.codes[0]);

      expect(statuses).toEqual([400, 400, 400, 400]);
      expect(fifth.statusCode).toBe(400);
      expect(fifth.json()).toMatchObject({ code: 'attempts_exhausted' });
      expect(challengeRow(attemptId).consumedReason).toBe('attempts_exhausted');
      expect(after.statusCode).toBe(429);
      expect(after.json()).toMatchObject({ code: 'attempts_exhausted' });
      expect(setCookieHeaders(after)).toEqual([]);
    });

    it('rejects an expired code with 400 without incrementing attempts', async () => {
      const { attemptId } = await startLogin();
      await ageChallenge(attemptId, 600);

      const res = await confirmCode(attemptId, h.mail.codes[0]);

      expect(res.statusCode).toBe(400);
      expect(challengeRow(attemptId).attempts).toBe(0);
      expect(h.logs.events()).toContain('auth.challenge.expired');
    });

    it('enforces the 60s resend cooldown with 429 and Retry-After', async () => {
      const { attemptId } = await startLogin();

      const res = await resend(attemptId);

      expect(res.statusCode).toBe(429);
      expect(res.json()).toMatchObject({ code: 'resend_cooldown' });
      expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
      expect(Number(res.headers['retry-after'])).toBeLessThanOrEqual(60);
    });

    it('enforces the cooldown on a repeated POST /auth/login too', async () => {
      await startLogin();

      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
      });

      expect(res.statusCode).toBe(429);
      expect(h.mail.codes).toHaveLength(1);
    });

    it('resend after the cooldown rotates the secret, resets attempts and works past the TTL', async () => {
      const { attemptId } = await startLogin();
      await confirmCode(attemptId, wrongCode(h.mail.codes[0]));
      await ageChallenge(attemptId, 700);
      const oldHash = challengeRow(attemptId).secretHash;

      const res = await resend(attemptId);

      expect(res.statusCode).toBe(202);
      expect(res.json()).toMatchObject({ attemptId, method: 'otp' });
      const row = challengeRow(attemptId);
      expect(row.attempts).toBe(0);
      expect(row.secretHash).not.toBe(oldHash);
      expect(h.mail.codes).toHaveLength(2);
      expect((await confirmCode(attemptId, h.mail.codes[1])).statusCode).toBe(
        204,
      );
    });

    it('a new login replaces the prior challenge after the cooldown', async () => {
      const first = await startLogin();
      await ageChallenge(first.attemptId, 61);

      const second = await startLogin();

      expect(second.attemptId).not.toBe(first.attemptId);
      expect(challengeRow(first.attemptId).consumedReason).toBe('replaced');
      expect(
        (await confirmCode(first.attemptId, h.mail.codes[0])).statusCode,
      ).toBe(400);
      const active = h.db
        .all(LoginChallengeEntity)
        .filter((c) => c.consumedAt === null);
      expect(active).toHaveLength(1);
    });

    it('returns 503 when SMTP fails but keeps the challenge for resend', async () => {
      h.mail.failing = true;

      const res = await h.post('/auth/login', {
        body: { email: 'alice@example.com', password: PASSWORD },
      });

      expect(res.statusCode).toBe(503);
      const body = res.json<{ code: string; attemptId: string }>();
      expect(body).toEqual({
        code: 'mail_delivery_failed',
        message: expect.any(String) as string,
        confirmationRequired: true,
        method: 'otp',
        attemptId: expect.any(String) as string,
        retryAfterSeconds: 60,
      });
      expect(setCookieHeaders(res)).toEqual([]);
      expect(challengeRow(body.attemptId).consumedAt).toBeNull();
      h.mail.failing = false;
      await ageChallenge(body.attemptId, 61);
      expect((await resend(body.attemptId)).statusCode).toBe(202);
    });

    it('rejects confirmation with 401 invalid_credentials once the user is no longer active', async () => {
      const { attemptId } = await startLogin();
      await h.db
        .getRepository(UserEntity)
        .update({ id: userId }, { status: USER_STATUSES.BLOCKED });

      const res = await confirmCode(attemptId, h.mail.codes[0]);

      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ code: 'invalid_credentials' });
      expect(challengeRow(attemptId).consumedReason).toBe('user_inactive');
      expect((await resend(attemptId)).statusCode).toBe(400);
    });

    it('locks the user before the challenge on confirm', async () => {
      const { attemptId } = await startLogin();
      h.db.lockLog.length = 0;

      await confirmCode(attemptId, h.mail.codes[0]);

      expect(h.db.lockLog).toEqual([
        `users:${userId}`,
        `login_challenges:${attemptId}`,
      ]);
    });

    it.each([
      [
        '5-digit code',
        { attemptId: '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b', code: '12345' },
      ],
      [
        'non-numeric code',
        { attemptId: '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b', code: '12a456' },
      ],
      [
        'code and token together',
        {
          attemptId: '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b',
          code: '123456',
          token: 'x.y',
        },
      ],
      ['empty body', {}],
    ])(
      'rejects a malformed confirm payload (%s) with 400',
      async (_label, body) => {
        const res = await h.post('/auth/login/confirm', { body });

        expect(res.statusCode).toBe(400);
      },
    );

    it('returns 400 for an unknown attempt', async () => {
      const res = await confirmCode(
        '6f1c2b8e-4a3d-4e5f-9a7b-1c2d3e4f5a6b',
        '123456',
      );

      expect(res.statusCode).toBe(400);
    });

    it('keeps the original method when config switches to magic_link', async () => {
      const { attemptId } = await startLogin();
      h.env.LOGIN_EMAIL_CONFIRMATION_METHOD = 'magic_link';
      await ageChallenge(attemptId, 61);

      const res = await resend(attemptId);

      expect(res.json()).toMatchObject({ method: 'otp' });
      expect(h.mail.codes).toHaveLength(2);
      expect(h.mail.tokens).toHaveLength(0);
    });

    it('never logs codes or the plaintext email', async () => {
      const { attemptId } = await startLogin();
      await confirmCode(attemptId, wrongCode(h.mail.codes[0]));
      await confirmCode(attemptId, h.mail.codes[0]);

      const logged = h.logs.lines.join('\n');
      expect(logged).not.toContain(h.mail.codes[0]);
      expect(logged).not.toContain('alice@example.com');
      expect(logged).not.toContain(challengeRow(attemptId).secretHash);
    });
  });

  describe('magic link', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({
        LOGIN_EMAIL_CONFIRMATION_ENABLED: 'true',
        LOGIN_EMAIL_CONFIRMATION_METHOD: 'magic_link',
      });
      userId = await h.seedUser('alice@example.com');
    });

    it('sends an attemptId.secret token with a 32-byte base64url secret', async () => {
      const { attemptId, method } = await startLogin();

      expect(method).toBe('magic_link');
      const [id, secret] = h.mail.tokens[0].split('.');
      expect(id).toBe(attemptId);
      expect(Buffer.from(secret, 'base64url')).toHaveLength(32);
    });

    it('confirms via POST with the token and sets cookies', async () => {
      await startLogin();

      const res = await confirmToken(h.mail.tokens[0]);

      expect(res.statusCode).toBe(204);
      expect(setCookieHeaders(res)).toHaveLength(2);
    });

    it('rejects a tampered token with 400 and does not count attempts', async () => {
      const { attemptId } = await startLogin();
      const tampered = `${attemptId}.${Buffer.alloc(32, 7).toString('base64url')}`;

      for (let i = 0; i < 6; i += 1) {
        expect((await confirmToken(tampered)).statusCode).toBe(400);
      }

      expect(challengeRow(attemptId).attempts).toBe(0);
      expect((await confirmToken(h.mail.tokens[0])).statusCode).toBe(204);
    });

    it('rejects a token submitted as an OTP code payload', async () => {
      const { attemptId } = await startLogin();

      const res = await confirmCode(attemptId, '123456');

      expect(res.statusCode).toBe(400);
    });

    it('invalidates the previous token on resend', async () => {
      const { attemptId } = await startLogin();
      await ageChallenge(attemptId, 61);
      await resend(attemptId);

      expect((await confirmToken(h.mail.tokens[0])).statusCode).toBe(400);
      expect((await confirmToken(h.mail.tokens[1])).statusCode).toBe(204);
    });

    it('does not expose the confirm endpoint via GET', async () => {
      await startLogin();

      const res = await h.get(`/auth/login/confirm?token=${h.mail.tokens[0]}`);

      expect(res.statusCode).toBe(404);
    });

    it('never logs the token or its secret', async () => {
      await startLogin();
      await confirmToken(h.mail.tokens[0]);

      const logged = h.logs.lines.join('\n');
      expect(logged).not.toContain(h.mail.tokens[0].split('.')[1]);
    });
  });
});
