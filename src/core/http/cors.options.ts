import type { FastifyCorsOptions } from '@fastify/cors';
import { findTrustedOriginProblems, parseTrustedOrigins } from './origins';

export const CORS_ALLOWED_METHODS = [
  'GET',
  'HEAD',
  'PUT',
  'PATCH',
  'POST',
  'DELETE',
] as const;

export const CORS_ALLOWED_HEADERS = ['Content-Type', 'X-CSRF-Protection'];

export const CORS_EXPOSED_HEADERS = ['Retry-After'];

export interface CorsSettings {
  trustedOrigins: string | undefined;
  extraAllowedHeaders?: readonly string[];
}

type OriginCallback = (error: Error | null, allow: boolean) => void;

export function buildCorsOptions(settings: CorsSettings): FastifyCorsOptions {
  const problems = findTrustedOriginProblems(settings.trustedOrigins);
  if (problems.length > 0) {
    throw new Error(
      `CORS configuration rejected: ${problems.length} trusted origin(s) are not exact origins`,
    );
  }
  const allowed = new Set(parseTrustedOrigins(settings.trustedOrigins));
  return {
    origin: (origin: string | undefined, callback: OriginCallback) => {
      callback(null, origin !== undefined && allowed.has(origin));
    },
    credentials: true,
    methods: [...CORS_ALLOWED_METHODS],
    allowedHeaders: [
      ...CORS_ALLOWED_HEADERS,
      ...(settings.extraAllowedHeaders ?? []),
    ],
    exposedHeaders: [...CORS_EXPOSED_HEADERS],
    preflightContinue: false,
    optionsSuccessStatus: 204,
  };
}
