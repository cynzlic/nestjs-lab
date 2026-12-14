import { Injectable } from '@nestjs/common';
import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'crypto';
import { ConfigService } from '@/core/config/config.service';
import type { LoginChallengeSecretPort } from '@auth/application/ports/login-challenge-secret.port';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/domain/entities/verification-attempt.entity';

const MAGIC_LINK_SECRET_BYTES = 32;

@Injectable()
export class LoginChallengeSecretService implements LoginChallengeSecretPort {
  private readonly key: string;

  constructor(config: ConfigService) {
    this.key = config.get('LOGIN_CHALLENGE_HMAC_KEY');
  }

  generate(method: VerificationMethod): string {
    return method === VERIFICATION_METHODS.OTP
      ? randomInt(0, 1_000_000).toString().padStart(6, '0')
      : randomBytes(MAGIC_LINK_SECRET_BYTES).toString('base64url');
  }

  hash(attemptId: string, secret: string): string {
    return createHmac('sha256', this.key)
      .update(`${attemptId}:${secret}`, 'utf8')
      .digest('hex');
  }

  matches(storedHash: string, attemptId: string, secret: string): boolean {
    const expected = Buffer.from(storedHash, 'hex');
    const actual = Buffer.from(this.hash(attemptId, secret), 'hex');
    return (
      expected.length > 0 &&
      expected.length === actual.length &&
      timingSafeEqual(expected, actual)
    );
  }
}
