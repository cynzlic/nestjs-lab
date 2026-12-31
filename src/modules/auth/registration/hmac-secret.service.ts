import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import {
  constantTimeEqualHex,
  generateLinkToken,
  generateOtpCode,
  hmacSha256Hex,
} from '@auth/shared/secrets';

@Injectable()
export class HmacSecretService {
  private readonly hmacSecret: string;

  constructor(config: ConfigService) {
    this.hmacSecret = config.get('VERIFICATION_HMAC_SECRET');
  }

  generateSixDigitCode(): string {
    return generateOtpCode();
  }

  generateLinkToken(): string {
    return generateLinkToken();
  }

  computeHmacHex(secret: string): string {
    return hmacSha256Hex(this.hmacSecret, secret);
  }

  constantTimeEqualHex(expectedHex: string, actualHex: string): boolean {
    return constantTimeEqualHex(expectedHex, actualHex);
  }
}
