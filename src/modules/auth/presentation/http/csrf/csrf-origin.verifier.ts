import { Injectable } from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { ConfigService } from '@/core/config/config.service';

export const CSRF_HEADER = 'x-csrf-protection';
const CSRF_HEADER_VALUE = '1';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const CROSS_ORIGIN_FETCH_SITES = new Set(['cross-site', 'same-site']);

type HeaderSource = Pick<FastifyRequest, 'method' | 'headers'>;

function headerValue(request: HeaderSource, name: string): string | undefined {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

export function toOrigin(url: string): string | null {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

export function parseTrustedOrigins(raw: string | undefined): string[] {
  return (raw ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);
}

export function isStateChangingMethod(method: string): boolean {
  return !SAFE_METHODS.has(method.toUpperCase());
}

@Injectable()
export class CsrfOriginVerifier {
  private readonly selfOrigin: string | null;
  private readonly trustedOrigins: ReadonlySet<string>;

  constructor(config: ConfigService) {
    this.selfOrigin = toOrigin(config.get('APP_PUBLIC_URL') ?? '');
    this.trustedOrigins = new Set(
      parseTrustedOrigins(config.get('AUTH_TRUSTED_ORIGINS')),
    );
  }

  isAllowed(request: HeaderSource): boolean {
    if (!isStateChangingMethod(request.method)) {
      return true;
    }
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
