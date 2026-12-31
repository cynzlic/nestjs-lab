import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/shared/verification-method';
import {
  constantTimeEqualHex,
  generateLinkToken,
  generateOtpCode,
  hmacSha256Hex,
} from '@auth/shared/secrets';

@Injectable()
export class LoginChallengeSecretService {
  private readonly key: string;

  constructor(config: ConfigService) {
    this.key = config.get('LOGIN_CHALLENGE_HMAC_KEY');
  }

  generate(method: VerificationMethod): string {
    return method === VERIFICATION_METHODS.OTP
      ? generateOtpCode()
      : generateLinkToken();
  }

  hash(attemptId: string, secret: string): string {
    return hmacSha256Hex(this.key, `${attemptId}:${secret}`);
  }

  matches(storedHash: string, attemptId: string, secret: string): boolean {
    return constantTimeEqualHex(storedHash, this.hash(attemptId, secret));
  }
}
