import { createHmac } from 'crypto';
import {
  constantTimeEqualHex,
  generateLinkToken,
  generateOtpCode,
  hmacSha256Hex,
} from './secrets';

describe('auth secrets', () => {
  it('generates 6-digit OTP codes', () => {
    for (let i = 0; i < 50; i += 1) {
      expect(generateOtpCode()).toMatch(/^\d{6}$/);
    }
  });

  it('generates 32-byte base64url link tokens', () => {
    const token = generateLinkToken();
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(token, 'base64url')).toHaveLength(32);
    expect(generateLinkToken()).not.toBe(token);
  });

  it('computes a keyed HMAC-SHA256 so different keys never collide', () => {
    expect(hmacSha256Hex('key-a', 'value')).toBe(
      createHmac('sha256', 'key-a').update('value').digest('hex'),
    );
    expect(hmacSha256Hex('key-a', 'value')).not.toBe(
      hmacSha256Hex('key-b', 'value'),
    );
  });

  it('compares hex digests in constant time and rejects empty or mismatched lengths', () => {
    expect(constantTimeEqualHex('abcd', 'abcd')).toBe(true);
    expect(constantTimeEqualHex('abcd', 'abce')).toBe(false);
    expect(constantTimeEqualHex('abcd', 'abcdef')).toBe(false);
    expect(constantTimeEqualHex('', '')).toBe(false);
  });
});
