import type { FastifyReply, FastifyRequest } from 'fastify';
import type { LoginService } from '@auth/application/services/login.service';
import type { LoginChallengeService } from '@auth/application/services/login-challenge.service';
import { ServiceUnavailableError } from '@auth/domain/errors/auth.errors';
import type { AuthCookieService } from './cookies/auth-cookie.service';
import { LoginController } from './login.controller';

const ATTEMPT = '0b6f3c1e-2d4a-4f5b-8c7d-9e0f1a2b3c4d';
const tokens = { accessToken: 'a', refreshToken: 'r' };
const challenge = {
  confirmationRequired: true as const,
  method: 'otp' as const,
  attemptId: ATTEMPT,
  expiresInSeconds: 600,
  resendAfterSeconds: 60,
};

function setup() {
  const loginService = { execute: jest.fn() };
  const challengeService = {
    confirm: jest.fn().mockResolvedValue(tokens),
    resend: jest.fn().mockResolvedValue(challenge),
  };
  const cookies = { setSessionCookies: jest.fn() };
  const reply = { status: jest.fn().mockReturnThis() };
  const request = { ip: '203.0.113.2' } as FastifyRequest;
  const controller = new LoginController(
    loginService as unknown as LoginService,
    challengeService as unknown as LoginChallengeService,
    cookies as unknown as AuthCookieService,
  );
  return {
    controller,
    loginService,
    challengeService,
    cookies,
    reply,
    replyArg: reply as unknown as FastifyReply,
    request,
  };
}

describe('LoginController', () => {
  it('sets cookies and answers 204 with no body for a direct login', async () => {
    const ctx = setup();
    ctx.loginService.execute.mockResolvedValue({ kind: 'session', tokens });

    const body = await ctx.controller.login(
      { email: 'user@example.com', password: ' p 1 ' },
      ctx.request,
      ctx.replyArg,
    );

    expect(body).toBeUndefined();
    expect(ctx.reply.status).toHaveBeenCalledWith(204);
    expect(ctx.cookies.setSessionCookies).toHaveBeenCalledWith(
      ctx.replyArg,
      tokens,
    );
    expect(ctx.loginService.execute).toHaveBeenCalledWith(
      expect.objectContaining({ password: ' p 1 ', ip: '203.0.113.2' }),
    );
  });

  it('answers 202 with the challenge and sets no cookies', async () => {
    const ctx = setup();
    ctx.loginService.execute.mockResolvedValue({
      kind: 'challenge',
      challenge,
    });

    await expect(
      ctx.controller.login(
        { email: 'user@example.com', password: 'p' },
        ctx.request,
        ctx.replyArg,
      ),
    ).resolves.toEqual(challenge);
    expect(ctx.reply.status).toHaveBeenCalledWith(202);
    expect(ctx.cookies.setSessionCookies).not.toHaveBeenCalled();
  });

  it('sets no cookies when signing fails during login', async () => {
    const ctx = setup();
    ctx.loginService.execute.mockRejectedValue(
      new ServiceUnavailableError('token_signing'),
    );

    await expect(
      ctx.controller.login(
        { email: 'user@example.com', password: 'p' },
        ctx.request,
        ctx.replyArg,
      ),
    ).rejects.toThrow(ServiceUnavailableError);
    expect(ctx.cookies.setSessionCookies).not.toHaveBeenCalled();
  });

  it('confirms an OTP and sets cookies', async () => {
    const ctx = setup();
    await ctx.controller.confirm(
      { attemptId: ATTEMPT, code: '123456' },
      ctx.request,
      ctx.replyArg,
    );
    expect(ctx.challengeService.confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        attemptId: ATTEMPT,
        secret: '123456',
        method: 'otp',
      }),
    );
    expect(ctx.cookies.setSessionCookies).toHaveBeenCalled();
  });

  it('splits a magic-link token into attemptId and secret', async () => {
    const ctx = setup();
    const secret = 'S'.repeat(43);
    await ctx.controller.confirm(
      { token: `${ATTEMPT}.${secret}` },
      ctx.request,
      ctx.replyArg,
    );
    expect(ctx.challengeService.confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        attemptId: ATTEMPT,
        secret,
        method: 'magic_link',
      }),
    );
  });

  it('sets no cookies when confirmation fails', async () => {
    const ctx = setup();
    ctx.challengeService.confirm.mockRejectedValue(
      new ServiceUnavailableError('token_signing'),
    );
    await expect(
      ctx.controller.confirm(
        { attemptId: ATTEMPT, code: '123456' },
        ctx.request,
        ctx.replyArg,
      ),
    ).rejects.toThrow(ServiceUnavailableError);
    expect(ctx.cookies.setSessionCookies).not.toHaveBeenCalled();
  });

  it('delegates resend by attemptId', async () => {
    const ctx = setup();
    await expect(
      ctx.controller.resend({ attemptId: ATTEMPT }, ctx.request),
    ).resolves.toEqual(challenge);
    expect(ctx.challengeService.resend).toHaveBeenCalledWith(
      expect.objectContaining({ attemptId: ATTEMPT, ip: '203.0.113.2' }),
    );
  });
});
