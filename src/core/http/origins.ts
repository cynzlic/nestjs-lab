export const WILDCARD_ORIGIN = '*';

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

export function isExactOrigin(value: string): boolean {
  if (value.includes(WILDCARD_ORIGIN)) {
    return false;
  }
  const origin = toOrigin(value);
  return (
    origin !== null &&
    origin !== 'null' &&
    origin === value &&
    (value.startsWith('https://') || value.startsWith('http://'))
  );
}

export function findTrustedOriginProblems(raw: string | undefined): string[] {
  return parseTrustedOrigins(raw).filter((origin) => !isExactOrigin(origin));
}
