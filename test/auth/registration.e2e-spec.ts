import { USER_STATUSES } from '@/modules/users';
import { UserEntity } from '@/modules/users/user.entity';
import { VerificationAttemptEntity } from '@auth/registration/verification-attempt.entity';
import { UserRoleEntity } from '@/modules/rbac/user-role.entity';
import {
  type AuthHttpHarness,
  createAuthHttpHarness,
  setCookieHeaders,
} from './auth-http.harness';

const PASSWORD = '  Strong pass 7  ';

interface PendingBody {
  confirmationRequired: boolean;
  method: string;
  attemptId: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

describe('Registration (integration)', () => {
  let h: AuthHttpHarness;

  const register = (email: string, password = PASSWORD, ip?: string) =>
    h.post('/auth/register', { body: { email, password }, ip });

  const userByEmail = (email: string) =>
    h.db.all(UserEntity).find((u) => u.email === email);

  const attemptOf = (attemptId: string) => {
    const row = h.db
      .all(VerificationAttemptEntity)
      .find((a) => a.id === attemptId);
    if (!row) {
      throw new Error('attempt not persisted');
    }
    return row;
  };

  const wrongCode = (code: string) =>
    String((Number(code) + 1) % 1_000_000).padStart(6, '0');

  afterEach(async () => {
    await h.close();
  });

  describe('confirmation disabled', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({
        REGISTRATION_CONFIRMATION_REQUIRED: 'false',
      });
    });

    it('returns 201 with id, normalized email and active status, and assigns the user role', async () => {
      const res = await register('  New.User+tag@Example.COM ');

      expect(res.statusCode).toBe(201);
      const body = res.json<{ id: string }>();
      expect(body).toEqual({
        id: expect.any(String) as string,
        email: 'new.user+tag@example.com',
        status: 'active',
      });
      expect(setCookieHeaders(res)).toEqual([]);
      expect(
        h.db.all(UserRoleEntity).filter((r) => r.userId === body.id),
      ).toHaveLength(1);
    });

    it('keeps +tag addresses distinct', async () => {
      expect((await register('user@example.com')).statusCode).toBe(201);
      expect((await register('user+tag@example.com')).statusCode).toBe(201);
    });

    it('maps a duplicate normalized email to 409', async () => {
      await register('dup@example.com');

      const res = await register('  DUP@example.com');

      expect(res.statusCode).toBe(409);
      expect(res.json()).toMatchObject({ code: 'EMAIL_ALREADY_TAKEN' });
    });

    it('stores only a password hash and never returns it', async () => {
      const res = await register('hash@example.com');

      const stored = userByEmail('hash@example.com');
      expect(stored?.passwordHash).toMatch(/^\$argon2id\$/);
      expect(res.body).not.toContain(stored?.passwordHash ?? '<missing>');
      expect(res.body).not.toContain(PASSWORD);
    });

    it.each([
      ['7 characters', 'abcdef1'],
      ['no digit', 'abcdefgh'],
      ['no letter', '12345678'],
      ['overlong (129 chars)', `${'a1'.repeat(64)}b`],
    ])('rejects a password with %s using 400', async (_label, password) => {
      const res = await register('weak@example.com', password);

      expect(res.statusCode).toBe(400);
      expect(userByEmail('weak@example.com')).toBeUndefined();
    });

    it('accepts letters from any alphabet', async () => {
      expect((await register('cyr@example.com', 'пароль12')).statusCode).toBe(
        201,
      );
    });

    it('returns 503 when the database is unavailable', async () => {
      h.db.failNext(
        Object.assign(new Error('connect ECONNREFUSED'), {
          code: 'ECONNREFUSED',
        }),
      );

      const res = await register('down@example.com');

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'service_unavailable' });
    });

    it('limits registration per IP using the configured threshold', async () => {
      const statuses: number[] = [];
      for (let i = 0; i < 6; i += 1) {
        statuses.push(
          (await h.post('/auth/register', { body: {}, ip: '192.0.2.90' }))
            .statusCode,
        );
      }

      expect(statuses).toEqual([400, 400, 400, 400, 400, 429]);
      expect(h.logs.events()).toContain('auth.rate_limited');
    });
  });

  describe('configured registration threshold', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({ REGISTRATION_RATE_LIMIT: '2' });
    });

    it('applies REGISTRATION_RATE_LIMIT to register and resend', async () => {
      const ip = '192.0.2.91';
      const send = (url: string) =>
        h.post(url, { body: {}, ip }).then((r) => r.statusCode);

      const registerStatuses = [
        await send('/auth/register'),
        await send('/auth/register'),
        await send('/auth/register'),
      ];
      const resendStatuses = [
        await send('/auth/register/resend'),
        await send('/auth/register/resend'),
        await send('/auth/register/resend'),
      ];

      expect(registerStatuses).toEqual([400, 400, 429]);
      expect(resendStatuses).toEqual([400, 400, 429]);
    });
  });

  describe('confirmation enabled (otp)', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({
        REGISTRATION_CONFIRMATION_REQUIRED: 'true',
        REGISTRATION_CONFIRMATION_METHOD: 'otp',
      });
    });

    const startRegistration = async () => {
      const res = await register('pending@example.com');
      expect(res.statusCode).toBe(202);
      return res.json<PendingBody>();
    };

    const confirm = (attemptId: string, code: string) =>
      h.post('/auth/register/confirm', { body: { attemptId, code } });

    it('returns 202 with the pending contract, a pending user without a role, and no secrets', async () => {
      const res = await register('pending@example.com');

      expect(res.statusCode).toBe(202);
      expect(res.json()).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId: expect.any(String) as string,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      const user = userByEmail('pending@example.com');
      expect(user?.status).toBe(USER_STATUSES.PENDING);
      expect(h.db.all(UserRoleEntity)).toHaveLength(0);
      expect(h.mail.codes[0]).toMatch(/^\d{6}$/);
      expect(res.body).not.toContain(h.mail.codes[0]);
    });

    it('confirms with 200, activates the user and assigns the role', async () => {
      const { attemptId } = await startRegistration();

      const res = await confirm(attemptId, h.mail.codes[0]);

      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({
        id: expect.any(String) as string,
        email: 'pending@example.com',
        status: 'active',
      });
      expect(userByEmail('pending@example.com')?.status).toBe(
        USER_STATUSES.ACTIVE,
      );
      expect(h.db.all(UserRoleEntity)).toHaveLength(1);
      expect((await confirm(attemptId, h.mail.codes[0])).statusCode).toBe(400);
    });

    it('exhausts the attempt on the 5th wrong code and answers 429 afterwards', async () => {
      const { attemptId } = await startRegistration();
      const bad = wrongCode(h.mail.codes[0]);

      const statuses: number[] = [];
      for (let i = 0; i < 5; i += 1) {
        statuses.push((await confirm(attemptId, bad)).statusCode);
      }
      const after = await confirm(attemptId, h.mail.codes[0]);

      expect(statuses).toEqual([400, 400, 400, 400, 400]);
      expect(after.statusCode).toBe(429);
    });

    it('rejects a confirmation for a user blocked after registration', async () => {
      const { attemptId } = await startRegistration();
      const user = userByEmail('pending@example.com');
      await h.db
        .getRepository(UserEntity)
        .update({ id: user?.id }, { status: USER_STATUSES.BLOCKED });

      const res = await confirm(attemptId, h.mail.codes[0]);

      expect(res.statusCode).toBe(400);
      expect(userByEmail('pending@example.com')?.status).toBe(
        USER_STATUSES.BLOCKED,
      );
      expect(h.db.all(UserRoleEntity)).toHaveLength(0);
    });

    it('treats a duplicate pending email as 409', async () => {
      await startRegistration();

      const res = await register('pending@example.com');

      expect(res.statusCode).toBe(409);
    });

    it('returns 503 on mail failure, keeps the pending user and attempt, and recovers via resend', async () => {
      h.mail.failing = true;

      const res = await register('pending@example.com');

      expect(res.statusCode).toBe(503);
      const user = userByEmail('pending@example.com');
      expect(user?.status).toBe(USER_STATUSES.PENDING);
      const attempts = h.db
        .all(VerificationAttemptEntity)
        .filter((a) => a.userId === user?.id);
      expect(attempts).toHaveLength(1);

      expect((await register('pending@example.com')).statusCode).toBe(409);

      h.mail.failing = false;
      const resent = await h.post('/auth/register/resend', {
        body: { email: 'pending@example.com' },
      });
      expect(resent.statusCode).toBe(202);
      const { attemptId } = resent.json<PendingBody>();
      expect((await confirm(attemptId, h.mail.codes[0])).statusCode).toBe(200);
    });

    it('enforces the 60s resend cooldown with 429', async () => {
      await startRegistration();

      const res = await h.post('/auth/register/resend', {
        body: { email: 'pending@example.com' },
      });

      expect(res.statusCode).toBe(429);
      expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    });

    it('resend rotates the code and resets the failed counter', async () => {
      const { attemptId } = await startRegistration();
      await confirm(attemptId, wrongCode(h.mail.codes[0]));
      await h.db
        .getRepository(VerificationAttemptEntity)
        .update(
          { id: attemptId },
          { lastSentAt: new Date(Date.now() - 61_000) },
        );
      const oldHmac = attemptOf(attemptId).secretHmac;

      const res = await h.post('/auth/register/resend', {
        body: { email: 'pending@example.com' },
      });

      expect(res.statusCode).toBe(202);
      expect(attemptOf(attemptId).failedAttempts).toBe(0);
      expect(attemptOf(attemptId).secretHmac).not.toBe(oldHmac);
      expect((await confirm(attemptId, h.mail.codes[0])).statusCode).toBe(400);
      expect((await confirm(attemptId, h.mail.codes[1])).statusCode).toBe(200);
    });

    it('never logs the password, code or plaintext email', async () => {
      const { attemptId } = await startRegistration();
      await confirm(attemptId, h.mail.codes[0]);

      const logged = h.logs.lines.join('\n');
      expect(logged).not.toContain(PASSWORD);
      expect(logged).not.toContain(h.mail.codes[0]);
      expect(logged).not.toContain('pending@example.com');
    });
  });

  describe('confirmation enabled (magic link)', () => {
    beforeEach(async () => {
      h = await createAuthHttpHarness({
        REGISTRATION_CONFIRMATION_REQUIRED: 'true',
        REGISTRATION_CONFIRMATION_METHOD: 'magic_link',
      });
    });

    it('activates via POST with a 32-byte token and rejects GET', async () => {
      const res = await register('link@example.com');
      expect(res.json()).toMatchObject({ method: 'magic_link' });
      const token = h.mail.tokens[0];
      expect(Buffer.from(token, 'base64url')).toHaveLength(32);

      const viaGet = await h.get(`/auth/register/confirm?token=${token}`);
      const viaPost = await h.post('/auth/register/confirm', {
        body: { token },
      });

      expect(viaGet.statusCode).toBe(404);
      expect(viaPost.statusCode).toBe(200);
      expect(h.logs.lines.join('\n')).not.toContain(token);
    });
  });
});
