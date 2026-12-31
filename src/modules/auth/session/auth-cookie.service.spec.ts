import type { FastifyReply } from 'fastify';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { AuthCookieService } from './auth-cookie.service';

function fakeReply() {
  const setCookie = jest.fn();
  return { reply: { setCookie } as unknown as FastifyReply, setCookie };
}

describe('AuthCookieService', () => {
  const tokens = { accessToken: 'access.jwt', refreshToken: 'refresh.jwt' };

  it('sets host-only HttpOnly Secure SameSite=Strict cookies with the right paths and lifetimes', () => {
    const { reply, setCookie } = fakeReply();
    new AuthCookieService(makeConfig()).setSessionCookies(reply, tokens);

    expect(setCookie).toHaveBeenCalledWith('access_token', 'access.jwt', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
      maxAge: 900,
    });
    expect(setCookie).toHaveBeenCalledWith('refresh_token', 'refresh.jwt', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/auth/refresh',
      maxAge: 2_592_000,
    });
    for (const [, , options] of setCookie.mock.calls as [
      string,
      string,
      object,
    ][]) {
      expect(options).not.toHaveProperty('domain');
    }
  });

  it('uses SameSite=None while keeping Secure for cross-site deployments', () => {
    const { reply, setCookie } = fakeReply();
    new AuthCookieService(
      makeConfig({ AUTH_COOKIE_SAME_SITE: 'none' }),
    ).setSessionCookies(reply, tokens);

    expect(setCookie).toHaveBeenCalledWith(
      'access_token',
      'access.jwt',
      expect.objectContaining({ sameSite: 'none', secure: true }),
    );
  });

  it('clears both cookies with matching attributes and Max-Age=0', () => {
    const { reply, setCookie } = fakeReply();
    new AuthCookieService(makeConfig()).clearSessionCookies(reply);

    expect(setCookie).toHaveBeenCalledWith('access_token', '', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
      maxAge: 0,
      expires: new Date(0),
    });
    expect(setCookie).toHaveBeenCalledWith('refresh_token', '', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/auth/refresh',
      maxAge: 0,
      expires: new Date(0),
    });
  });
});
