import { QueryFailedError } from 'typeorm';

const NETWORK_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENOTFOUND',
  'EPIPE',
]);

const UNAVAILABLE_SQLSTATES = new Set(['53300', '57P01', '57P02', '57P03']);

function errorCode(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null) {
    return undefined;
  }
  const source: unknown =
    error instanceof QueryFailedError ? error.driverError : error;
  if (typeof source !== 'object' || source === null || !('code' in source)) {
    return undefined;
  }
  return typeof source.code === 'string' ? source.code : undefined;
}

const UNAVAILABLE_MESSAGES = [
  'Connection terminated',
  'connect ECONNREFUSED',
  'timeout exceeded when trying to connect',
] as const;

export function isDatabaseUnavailableError(error: unknown): boolean {
  const code = errorCode(error);
  if (code !== undefined) {
    return (
      NETWORK_ERROR_CODES.has(code) ||
      UNAVAILABLE_SQLSTATES.has(code) ||
      code.startsWith('08')
    );
  }
  return (
    error instanceof Error &&
    UNAVAILABLE_MESSAGES.some((message) => error.message.includes(message))
  );
}
