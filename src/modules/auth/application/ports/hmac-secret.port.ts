export const HMAC_SECRET_PORT = Symbol('HMAC_SECRET_PORT');

export interface HmacSecretPort {
  generateSixDigitCode(): string;
  generateLinkToken(): string;
  computeHmacHex(secret: string): string;
  constantTimeEqualHex(expectedHex: string, actualHex: string): boolean;
}
