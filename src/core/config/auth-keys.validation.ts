export const AUTH_SIGNING_KEY_NAMES = [
  'JWT_ACCESS_SECRET',
  'JWT_REFRESH_SECRET',
  'LOGIN_CHALLENGE_HMAC_KEY',
] as const;

export type AuthSigningKeyName = (typeof AUTH_SIGNING_KEY_NAMES)[number];

export const MIN_AUTH_KEY_BYTES = 32;

const DISTINCT_KEY_NAMES = [
  ...AUTH_SIGNING_KEY_NAMES,
  'VERIFICATION_HMAC_SECRET',
] as const;

const PLACEHOLDER_MARKERS = [
  'changeme',
  'change-me',
  'change_me',
  'placeholder',
  'example',
  'default',
  'dummy',
  'insecure',
  'your-',
  'your_',
  'test-secret',
  'test_secret',
  'testsecret',
  'test-key',
  'test_key',
] as const;

const MIN_DISTINCT_CHARACTERS = 10;

function readKey(env: Record<string, unknown>, name: string): string | null {
  const value = env[name];
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function describeWeakness(name: string, value: string): string | null {
  if (Buffer.byteLength(value, 'utf8') < MIN_AUTH_KEY_BYTES) {
    return `${name} must be at least ${MIN_AUTH_KEY_BYTES} bytes`;
  }
  const lowered = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((marker) => lowered.includes(marker))) {
    return `${name} looks like a placeholder or test value`;
  }
  if (new Set(value).size < MIN_DISTINCT_CHARACTERS) {
    return `${name} has too little entropy`;
  }
  return null;
}

export function findAuthKeyProblems(env: Record<string, unknown>): string[] {
  const problems: string[] = [];

  for (const name of AUTH_SIGNING_KEY_NAMES) {
    const value = readKey(env, name);
    if (value === null) {
      problems.push(`${name} is missing or empty`);
      continue;
    }
    const weakness = describeWeakness(name, value);
    if (weakness !== null) {
      problems.push(weakness);
    }
  }

  for (let i = 0; i < DISTINCT_KEY_NAMES.length; i += 1) {
    for (let j = i + 1; j < DISTINCT_KEY_NAMES.length; j += 1) {
      const left = readKey(env, DISTINCT_KEY_NAMES[i]);
      const right = readKey(env, DISTINCT_KEY_NAMES[j]);
      if (left !== null && left === right) {
        problems.push(
          `${DISTINCT_KEY_NAMES[i]} and ${DISTINCT_KEY_NAMES[j]} must be distinct`,
        );
      }
    }
  }

  return problems;
}

export function assertAuthKeys(env: Record<string, unknown>): void {
  const problems = findAuthKeyProblems(env);
  if (problems.length > 0) {
    throw new Error(
      `Invalid authentication key configuration: ${problems.join('; ')}`,
    );
  }
}
