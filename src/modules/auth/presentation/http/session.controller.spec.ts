import type { FastifyReply, FastifyRequest } from 'fastify';
import type { CurrentUserService } from '@auth/application/services/current-user.service';
import type { SessionLifecycleService } from '@auth/application/services/session-lifecycle.service';
import {
  InvalidSessionError,
  ServiceUnavailableError,
} from '@auth/domain/errors/auth.errors';
import type { AuthCookieService } from './cookies/auth-cookie.service';
import { SessionController } from './session.controller';

const tokens = { accessToken: 'a', refreshToken: 'r' };

function setup() {
  const currentUser = { getProfile: jest.fn() };
  const lifecycle = {
    refresh: jest.fn().mockResolvedValue(tokens),
    logout: jest.fn(),
  };
  const cookies = {
    setSessionCookies: jest.fn(),
    clearSessionCookies: jest.fn(),
  };
  const controller = new SessionController(
    currentUser as unknown as CurrentUserService,
    lifecycle as unknown as SessionLifecycleService,
    cookies as unknown as AuthCookieService,
  );
  const reply = {} as FastifyReply;
  return { controller, currentUser, lifecycle, cookies, reply };
}

function request(parts: Partial<Record<string, unknown>>): FastifyRequest {
  return { ip: '203.0.113.3', headers: {}, ...parts } as FastifyRequest;
}

describe('SessionController', () => {
  describe('POST /auth/refresh', () => {
    it('reads the refresh token only from the refresh_token cookie and sets new cookies', async () => {
      const ctx = setup();

      await ctx.controller.refresh(
        request({ cookies: { refresh_token: 'refresh.jwt' } }),
        ctx.reply,
      );

      expect(ctx.lifecycle.refresh).toHaveBeenCalledWith('refresh.jwt', {
        ip: '203.0.113.3',
      });
      expect(ctx.cookies.setSessionCookies).toHaveBeenCalledWith(
        ctx.reply,
        tokens,
      );
    });

    it('ignores refresh tokens sent in body, query or headers', async () => {
      const ctx = setup();

      await ctx.controller.refresh(
        request({
          body: { refresh_token: 'body.jwt' },
          query: { refresh_token: 'query.jwt' },
          headers: { authorization: 'Bearer header.jwt' },
        }),
        ctx.reply,
      );

      expect(ctx.lifecycle.refresh).toHaveBeenCalledWith(undefined, {
        ip: '203.0.113.3',
      });
    });

    it.each([
      new InvalidSessionError(),
      new ServiceUnavailableError('token_signing'),
    ])('sets no cookies when refresh fails with %p', async (error) => {
      const ctx = setup();
      ctx.lifecycle.refresh.mockRejectedValue(error);

      await expect(ctx.controller.refresh(request({}), ctx.reply)).rejects.toBe(
        error,
      );
      expect(ctx.cookies.setSessionCookies).not.toHaveBeenCalled();
    });
  });

  describe('POST /auth/logout', () => {
    it('clears both cookies even without any token', () => {
      const ctx = setup();

      ctx.controller.logout(request({}), ctx.reply);

      expect(ctx.cookies.clearSessionCookies).toHaveBeenCalledWith(ctx.reply);
      expect(ctx.lifecycle.logout).toHaveBeenCalledWith({
        ip: '203.0.113.3',
      });
    });

    it('clears cookies even with invalid tokens and is idempotent', () => {
      const ctx = setup();
      const withJunk = request({
        cookies: { access_token: 'junk', refresh_token: 'junk' },
      });

      ctx.controller.logout(withJunk, ctx.reply);
      ctx.controller.logout(withJunk, ctx.reply);

      expect(ctx.cookies.clearSessionCookies).toHaveBeenCalledTimes(2);
    });
  });

  it('GET /auth/me returns the profile for the verified user id', async () => {
    const ctx = setup();
    ctx.currentUser.getProfile.mockResolvedValue({
      id: 'u',
      email: 'e',
      roles: [],
    });
    await expect(ctx.controller.me('u')).resolves.toEqual({
      id: 'u',
      email: 'e',
      roles: [],
    });
  });
});
