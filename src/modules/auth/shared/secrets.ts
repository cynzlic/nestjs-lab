import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'crypto';

const OTP_UPPER_BOUND = 1_000_000;
const OTP_LENGTH = 6;
const LINK_TOKEN_BYTES = 32;

export function generateOtpCode(): string {
  return randomInt(0, OTP_UPPER_BOUND).toString().padStart(OTP_LENGTH, '0');
}

export function generateLinkToken(): string {
  return randomBytes(LINK_TOKEN_BYTES).toString('base64url');
}

export function hmacSha256Hex(key: string, value: string): string {
  return createHmac('sha256', key).update(value, 'utf8').digest('hex');
}

export function constantTimeEqualHex(
  expectedHex: string,
  actualHex: string,
): boolean {
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = Buffer.from(actualHex, 'hex');
  return (
    expected.length > 0 &&
    expected.length === actual.length &&
    timingSafeEqual(expected, actual)
  );
}
