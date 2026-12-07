import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'crypto';

@Injectable()
export class HmacSecretService {
  private readonly hmacSecret: string;

  constructor(private readonly config: ConfigService) {
    this.hmacSecret = this.config.getOrThrow<string>(
      'VERIFICATION_HMAC_SECRET',
    );
  }

  generateSixDigitCode(): string {
    return randomInt(0, 1_000_000).toString().padStart(6, '0');
  }

  generateLinkToken(): string {
    return randomBytes(32).toString('base64url');
  }

  computeHmacHex(secret: string): string {
    return createHmac('sha256', this.hmacSecret)
      .update(secret, 'utf8')
      .digest('hex');
  }

  constantTimeEqualHex(expectedHex: string, actualHex: string): boolean {
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    const actualBuf = Buffer.from(actualHex, 'hex');

    if (expectedBuf.length === 0 || expectedBuf.length !== actualBuf.length) {
      return false;
    }

    return timingSafeEqual(expectedBuf, actualBuf);
  }
}
