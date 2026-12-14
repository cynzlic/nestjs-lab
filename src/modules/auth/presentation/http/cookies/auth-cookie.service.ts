import { Injectable } from '@nestjs/common';
import type { CookieSerializeOptions } from '@fastify/cookie';
import type { FastifyReply } from 'fastify';
import { ConfigService } from '@/core/config/config.service';
import type { IssuedTokenPair } from '@auth/application/ports/auth-token.port';
import {
  SESSION_COOKIE_PATHS,
  SESSION_COOKIES,
  TOKEN_TTL_SEC,
  TOKEN_USES,
} from '@auth/domain/policies/session.policy';

type SameSite = 'strict' | 'none';

@Injectable()
export class AuthCookieService {
  private readonly sameSite: SameSite;

  constructor(config: ConfigService) {
    this.sameSite =
      config.get('AUTH_COOKIE_SAME_SITE') === 'none' ? 'none' : 'strict';
  }

  setSessionCookies(reply: FastifyReply, tokens: IssuedTokenPair): void {
    reply.setCookie(SESSION_COOKIES.ACCESS, tokens.accessToken, {
      ...this.baseOptions(),
      path: SESSION_COOKIE_PATHS[TOKEN_USES.ACCESS],
      maxAge: TOKEN_TTL_SEC[TOKEN_USES.ACCESS],
    });
    reply.setCookie(SESSION_COOKIES.REFRESH, tokens.refreshToken, {
      ...this.baseOptions(),
      path: SESSION_COOKIE_PATHS[TOKEN_USES.REFRESH],
      maxAge: TOKEN_TTL_SEC[TOKEN_USES.REFRESH],
    });
  }

  clearSessionCookies(reply: FastifyReply): void {
    const expired = { maxAge: 0, expires: new Date(0) };
    reply.setCookie(SESSION_COOKIES.ACCESS, '', {
      ...this.baseOptions(),
      ...expired,
      path: SESSION_COOKIE_PATHS[TOKEN_USES.ACCESS],
    });
    reply.setCookie(SESSION_COOKIES.REFRESH, '', {
      ...this.baseOptions(),
      ...expired,
      path: SESSION_COOKIE_PATHS[TOKEN_USES.REFRESH],
    });
  }

  private baseOptions(): CookieSerializeOptions {
    return { httpOnly: true, secure: true, sameSite: this.sameSite };
  }
}
