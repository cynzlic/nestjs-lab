import { Injectable } from '@nestjs/common';
import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'crypto';
import { ConfigService } from '@/core/config/config.service';
import type { HmacSecretPort } from '@auth/application/ports/hmac-secret.port';

@Injectable()
export class HmacSecretService implements HmacSecretPort {
  private readonly hmacSecret: string;

  constructor(config: ConfigService) {
    this.hmacSecret = config.get('VERIFICATION_HMAC_SECRET');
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
