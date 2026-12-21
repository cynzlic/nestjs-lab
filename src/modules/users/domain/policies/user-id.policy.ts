export const USER_ID_MAX_LENGTH = 128;

const USER_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

export function isValidUserId(value: unknown): value is string {
  return typeof value === 'string' && USER_ID_PATTERN.test(value);
}
