import {
  type CanActivate,
  type ExecutionContext,
  Inject,
  Injectable,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { ConfigService } from '@/core/config/config.service';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';
import { CsrfRejectedError } from '@auth/domain/errors/auth.errors';

export const CSRF_HEADER = 'x-csrf-protection';
const CSRF_HEADER_VALUE = '1';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const CROSS_ORIGIN_FETCH_SITES = new Set(['cross-site', 'same-site']);

function headerValue(
  request: FastifyRequest,
  name: string,
): string | undefined {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

function toOrigin(url: string): string | null {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

@Injectable()
export class CsrfGuard implements CanActivate {
  private readonly selfOrigin: string | null;
  private readonly trustedOrigins: ReadonlySet<string>;

  constructor(
    config: ConfigService,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
  ) {
    this.selfOrigin = toOrigin(config.get('APP_PUBLIC_URL') ?? '');
    this.trustedOrigins = new Set(
      (config.get('AUTH_TRUSTED_ORIGINS') ?? '')
        .split(',')
        .map((origin) => origin.trim())
        .filter((origin) => origin.length > 0),
    );
  }

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<FastifyRequest>();
    if (SAFE_METHODS.has(request.method) || this.isAllowed(request)) {
      return true;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.CSRF_REJECTED, { ip: request.ip });
    throw new CsrfRejectedError();
  }

  private isAllowed(request: FastifyRequest): boolean {
    const origin = headerValue(request, 'origin');
    if (origin === undefined) {
      const fetchSite = headerValue(request, 'sec-fetch-site');
      return (
        fetchSite === undefined || !CROSS_ORIGIN_FETCH_SITES.has(fetchSite)
      );
    }
    if (origin === this.selfOrigin) {
      return true;
    }
    return (
      this.trustedOrigins.has(origin) &&
      headerValue(request, CSRF_HEADER) === CSRF_HEADER_VALUE
    );
  }
}
