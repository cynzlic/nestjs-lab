const PHOTO_KEY_MAX_LENGTH = 512;
const PHOTO_KEY_PATTERN = /^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+(?:\.webp)?$/;

export function isSafePhotoKey(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= PHOTO_KEY_MAX_LENGTH &&
    PHOTO_KEY_PATTERN.test(value)
  );
}
